---
status: proposed
date: 2026-12-09
decision-makers: []
consulted: []
informed: []
---

# ADR-0040. Customer-held encryption keys: stored content sealed with AES-256-GCM under data keys that a key the customer holds wraps, one key per tenant, the audit chain hashed over the ciphertext so it still verifies after the key is destroyed

## Context and Problem Statement

attenuo stores everything it knows in clear: the audit log, the lease store, the approvals with the arguments of each gated call, the notice outbox. Whoever reads the database file, a backup of it, a volume snapshot or a Postgres replica reads all of it. The [backup guide](../guides/backup-restore.md#what-to-back-up) says so: "a backup holds user subjects, the arguments of calls that asked for an approval, the run-limit HMAC keys and the whole lease registry".

The owner wants two things from one design:

1. **Encryption at rest** for self-hosted deployments: what is on disk, in backups and in replicas is ciphertext, and the key is somewhere else.
2. **Customer-held keys (BYOK) with crypto-shredding**, needed before a hosted version: the key that protects a tenant's data is held in the customer's own KMS. When the customer destroys the key or withdraws attenuo's access to it, nobody can read that tenant's stored data any more, including the operator of the service and anyone holding a backup.

The audit log makes this harder than "encrypt the database". The log is the evidence attenuo exists to keep: it is hash-chained, checkpoints over it are signed, it is pruned behind signed anchors, exported to SIEMs and checked by `attenuo audit verify` and by auditors with no access to the server. Encryption must not take that away, and it must be clear what an auditor can still prove once a key is gone.

How is stored data encrypted, under which keys, how does the chain stay verifiable, and what exactly does destroying a key destroy?

The build plan is in the [customer-held keys plan](../design/byok-plan.md). Five questions need the owner; they are in section 11, each with a recommendation.

### What the code does today

Read from `main` at a5861082 (schema 17).

- **The audit row.** `audit` (and `tenant_audit`, the same columns keyed by tenant) holds `seq`, `prev_hash`, `entry_hash`, `record_json` (the RFC 8785 canonical JSON of the `DecisionRecord`) and copies of record fields for queries: `at`, `decision`, `reason`, `originating_subject`, `agents`, `chain_depth`, `chain_digest`, `leases`, `server`, `tool`, `arguments_digest`, `session_id`, `policy_ids`, `kind`, `chain_id` (`crates/attenuo-audit/src/sqlite/schema.rs` lines 11 to 38; Postgres adds `record_id` and `epoch`, `crates/attenuo-audit/src/postgres/migrations.rs` lines 216 to 243).
- **What the hash covers.** `entry_hash` is SHA-256 of the canonical JSON array `["attenuo-audit-entry-v2", seq, prev_hash, record]` (`crates/attenuo-audit/src/log.rs` lines 60 to 95). The copied columns are not hashed; `entry_from_columns` refuses a row whose columns disagree with `record_json` (`log.rs` lines 120 to 200). On Postgres an insert trigger recomputes the same hash in SQL and checks `record_id` and `at` against the JSON (`crates/attenuo-audit/src/postgres/triggers.sql` lines 154 to 215). ADR-0037 left room for this ADR in one sentence: "the hash covers the canonical plaintext" ([ADR-0037](0037-postgres-and-high-availability.md) section 8).
- **What the record holds.** The arguments are only a digest (`arguments_digest`, an unsalted SHA-256 of the canonical arguments), but the record names the user (`originating_subject`), every agent, the server and tool, the chain digest, labels, approvals, budgets, usage and more (`crates/attenuo-core/src/decision.rs` lines 131 to 260). An unsalted hash of a record lets anyone who holds it test guesses at what it hides; the SIEM export already blinds its hashes for that reason when it omits arguments (`crates/attenuo-server/src/audit_export/wire.rs` lines 10 to 15).
- **Checkpoints and anchors** sign `(seq, head_hash, at, kid)` or the version 2 payload that names the tenant, and nothing of the content (`crates/attenuo-audit/src/checkpoint.rs`, `crates/attenuo-audit/src/chain.rs` lines 1 to 20). The signer re-checks each entry's hash before it signs (ADR-0035 amendment, item 13).
- **Clear content outside the log.** `approvals` keeps the full `arguments`, `untrusted_args`, the delegation `chain`, `labels`, `server`, `tool` and `approver_subject` (`sqlite/schema.rs` lines 117 to 138; `postgres/migrations.rs` lines 94 to 114). `notice_outbox.body` holds the notice sent to webhooks, with the user's subject and issuer, the agent, server and tool (`crates/attenuo-server/src/notify.rs` around line 980). `lease_subjects` holds each lease's user subject and issuer. `hop_limits` holds the issued limits. `leases.revoke_reason` holds an operator's text. `console_sessions` holds the SSO subject, display name and claims (`postgres/migrations.rs` lines 445 to 458). On Postgres, `audit_pending` holds whole records before they are chained (`postgres/migrations.rs` lines 332 to 338).
- **Keys stored next to the data.** The HMAC keys of run limits, the span index and per-user windows are rows of `budget_meta`, made in SQL and stored in clear (`sqlite/schema.rs` lines 171, 188 and 216). Each export sink's blind key is a column of its cursor row (`postgres/migrations.rs`, `audit_export_cursors.blind_key`). A database thief can use them to test guesses at the subjects behind `user_windows.user`.
- **Already digests or random ids.** `lease_sessions.session` is a SHA-256 of the session id; `used_credentials` keys are SHA-256 digests; `run_spans`, `budget_counters.value` and `user_windows.user` are HMACs; lease, approval and record ids are random UUIDs. Tokens are never stored: a lease row is all that is kept of a token.
- **Copies that leave.** SIEM sinks get records in clear (ADR-0036). Checkpoints and anchors go to `[audit.sink]`. Prune archives are ordinary export files (ADR-0015). OpenTelemetry spans carry `attenuo.server`, `attenuo.tool`, `attenuo.decision`, `attenuo.reason`, `attenuo.chain_id` and a keyed subject digest (`crates/attenuo-server/src/telemetry.rs` lines 460 to 570). `attenuo audit backup` copies the file page by page (`crates/attenuo-audit/src/sqlite/backup.rs`).
- **An external key service exists.** ADR-0035 put the issuer key in Vault Transit behind `ExternalSigner` (`crates/attenuo-token/src/signer.rs` line 29). The Vault client is `crates/attenuo-server/src/vault_signer.rs`: a token from a file or a variable, a private CA, no redirects, a bounded wait per call, a fail-fast window, pinned keys, a fake Vault over real HTTP in `crates/attenuo-server/tests/fake_vault/`. Its settings are `VaultSignerSection` (`crates/attenuo-server/src/config.rs` line 906). Tenant signing keys come from `[tenancy] keys_directory` or `[tenancy.vault] key_prefix`, never from a tenant's own file (`crates/attenuo-server/src/tenancy/keys.rs` lines 13 to 22, ADR-0039 section 2).
- **Crypto in the tree.** `ring` 0.17 (AES-256-GCM, ChaCha20-Poly1305, HMAC, HKDF, a system random source) and `zeroize` 1 are workspace dependencies (`Cargo.toml` lines 60 and 63). `deny.toml` allows Apache-2.0, MIT, BSD and ISC licences and bans OpenSSL. `ring` has no AES-GCM-SIV and no XChaCha20.
- **The CLI** depends on `attenuo-audit`, `attenuo-core`, `attenuo-token` and `attenuo-policy`, not on `attenuo-server` (`crates/attenuo-cli/Cargo.toml`), so it cannot reach the Vault client today.

## Decision Drivers

- After a key is destroyed, the data it protected cannot be read from the database, a backup, a replica or an archive, by anyone, within a stated time bound.
- The chain still verifies after a key is destroyed: order, count, integrity and signatures, with today's checkpoints and anchors, by `attenuo audit verify` and by an auditor who never had the key.
- One tenant's key can be destroyed without touching any other tenant.
- With encryption off, nothing changes: the same rows, hashes, exports and verifiers, byte for byte.
- Standard constructions only: an AEAD from `ring`, keys wrapped by a KMS's own encrypt call. No new cipher, mode or key derivation scheme.
- The first steps are useful alone: encryption at rest with a local key file, before any KMS.
- Fail closed: no row is written in clear where it should be sealed, and a key that is withdrawn stops reads and writes within the bound.
- What stays in clear, and what each clear field leaks, is written down, field by field.

## Considered Options

What the chain hashes (Owner decision 1):

- **H1. Hash the sealed envelope** (a new entry hash construction, version 3).
- H2. Keep hashing the plaintext record (version 2) and store only ciphertext.
- H3. Hash a salted commitment to the plaintext, with the salt inside the ciphertext.

Where encryption happens:

- **E1. In attenuo, per value (record, column), before the row is written.**
- E2. Transparent encryption of the database: SQLite with an encryption extension, Postgres with TDE or an encrypted volume.
- E3. Encrypt whole files and backups only.

Key hierarchy:

- **K1. Envelope: random data keys (DEKs) made by attenuo, wrapped by the customer's key (KEK) through the KMS's encrypt call, one KEK per tenant.**
- K2. Ask the KMS to encrypt and decrypt every value.
- K3. Derive data keys from the KEK locally (the KEK in attenuo's memory).

AEAD and nonces:

- **N1. AES-256-GCM from `ring`, a random 96-bit nonce per value, a DEK used by one process only and at most 2^28 times.**
- N2. AES-256-GCM with a counter nonce.
- N3. A nonce-misuse-resistant AEAD (AES-GCM-SIV) or a 192-bit nonce (XChaCha20-Poly1305) from a new crate.

Search on encrypted fields (Owner decision 2):

- **S1. A small clear header, keyed tags (blind indexes) in the existing query columns for names, the rest sealed.**
- S2. Only seq, time and id in clear; every filter decrypts and scans.
- S3. Everything a filter uses stays clear.

## Decision Outcome

H1, E1, K1, N1 and S1. Encryption is off by default: `[encryption]` absent means today's behaviour exactly.

### 1. What is sealed and what stays clear

The rule: **content and identities are sealed; structure, times, random ids, fixed codes and values that are already keyed digests stay clear.** Each clear field is there because something that runs without the key needs it: the chain, verification, pruning, retention by age, replication, the leader fence or a lookup on the request path.

**The audit record.** A sealed record is stored as an envelope in `record_json`. The envelope is canonical JSON with a clear header and the ciphertext of the whole canonical record:

```json
{"at":"2026-12-09T10:00:00Z","chain_id":"<lease uuid>","ct":"<base64url>","decision":"deny",
 "dek":"<dek id>","id":"<record uuid>","kind":"decision","nonce":"<base64url>",
 "reason":"policy_deny","sealed":"attenuo-sealed-record-v1"}
```

| Field | Clear or sealed | Why |
|---|---|---|
| `seq`, `prev_hash`, `entry_hash` | clear (columns) | The chain. |
| `id` | clear | Lookup by record id (`GET /admin/audit/records/{id}`, the Postgres `record_id` column and its trigger check), pending-record matching. A random UUID. |
| `at` | clear | Retention by age, the `since`/`until` filters, the checkpoint's `at`, the Postgres trigger's check. |
| `kind`, `decision`, `reason` | clear | Fixed codes. The filters of `GET /admin/audit` and the lookup of admin records by kind and decision use them (section 6). They show how much was allowed and denied, and when (Owner decision 2). |
| `chain_id`, `leases` | clear | Random lease UUIDs, clear in `leases` anyway. The run view and the lease tree read issuance records by chain (`crates/attenuo-audit/src/sqlite/log.rs` around line 2647). |
| `tenant` | clear | Which chain the row is in; checked by `ChainRef::check_record`. |
| `originating_subject`, `agents`, `server`, `tool` | **keyed tags** in their columns, sealed in the record | Filters (section 6). |
| everything else (`chain_digest`, `chain_depth`, `arguments_digest`, `session_id`, `policy_ids`, `policy_source`, labels, approval, budget, usage, result, search, ceiling, credential kind, single-writer info, binding flags) | **sealed** | Content. `arguments_digest` in clear would let a reader test guesses at arguments. |

The query columns of a sealed row hold the tags, or `''` for a sealed-only field, so the existing indexes and SQL keep working (section 6). `entry_from_columns` checks the header against the columns without the key, and, once it has opened the record, the record against the header and the tags against freshly computed tags: a row whose header, columns or tags disagree with its content is corrupt, as today.

**The lease store and other tables.** A sealed column value is a small envelope (`attenuo-sealed-value-v1`, a DEK id, a nonce, the ciphertext) stored in the same column, as text in SQLite and Postgres `TEXT` columns and as bytes where the column is `BYTEA`.

| Table | Sealed | Clear, and why | Tagged |
|---|---|---|---|
| `approvals` | `arguments`, `untrusted_args`, `chain`, `labels`, `server`, `tool`, `approver_subject` | ids, `chain_id`, `lease`, `state`, times, `jkt`, `x5t_s256`: lookups, expiry, holder binding (thumbprints of public keys) | `call_hash`: the identical-retry lookup (`approvals_call_idx`) uses a tag instead of the unsalted call hash |
| `notice_outbox` | `body` | ids, kind, approval id, delivery times: the delivery loop | |
| `lease_subjects` | `subject`, `issuer` | `id` | `subject`: revoke by user and the lease tree |
| `hop_limits` | `limits` | `lease` | |
| `leases` | `revoke_reason` | ids, parent, times: enforcement on every call | |
| `audit_pending` (Postgres) | `record_json` as the record's envelope | `record_id`, `slack`, `created_at` | |
| `console_sessions` | `display`, `claims` | digests, role, times | `subject`: ending every session of a subject |
| `lease_sessions`, `lease_cnf`, `lease_resources`, `lease_bindings`, `run_labels`, `run_spans`, `run_span_counts`, `budget_*`, `user_windows*`, `used_credentials`, cluster tables | nothing | already digests, HMACs, random ids, thumbprints, counters, configured names (upstream names, resource URLs, capability bindings) read on the request path; see the leak list below | |
| `checkpoints`, `audit_anchors`, `chain_meta`, export cursors | nothing | hashes, signatures, positions | |

`lease_bindings`, `lease_resources` and `run_labels` hold configured names (capability patterns, RFC 8707 resource URLs, upstream names) that the request path reads on every call. Sealing them is possible but costs an open per call; they are left clear in v1 and listed as a leak. Moving them is a later step if a customer asks.

**Keys stored in the database.** With encryption on, `budget_meta`'s three HMAC keys and each sink's blind key are stored wrapped by the platform's KEK, not in clear (plan PR 12). They stay platform keys, shared by tenants as today, so per-user windows and span indexes are not shredded per tenant; they hold only HMACs and are pruned by time.

### 2. The chain: hash the envelope (H1)

**Owner decision 1. Recommended: H1.**

A sealed entry's hash is SHA-256 of the canonical JSON array `["attenuo-audit-entry-v3", seq, prev_hash, envelope]`: the version 2 construction with a new tag, over the envelope instead of the record. Nothing else in the chain changes: `prev_hash` links, genesis hashes, checkpoints, anchors, the signer's re-checks, `audit_head`, the single-writer latch and the export cursors all work on `entry_hash` values and do not care what was hashed. The verifier picks the construction from the stored JSON (an object with `sealed` is an envelope) and the tag is inside the hash, so a row cannot verify under both.

| | H1: hash the envelope | H2: hash the plaintext | H3: hash a salted commitment |
|---|---|---|---|
| Verify without the key | Everything: links, hashes, checkpoints, anchors | Links between stored hashes and the signed heads only; no entry hash can be recomputed | Everything, over the commitments |
| After the key is destroyed | Same as before | The log can no longer be checked entry by entry: rows between two checkpoints could be replaced by any hashes that link | Same as H1 |
| Guess testing by whoever holds a row | None: the hash covers a random nonce and ciphertext | Yes: rebuild a record with a guessed argument or subject, hash it, compare (the reason `wire.rs` blinds hashes) | None while the salt is secret |
| Postgres trigger | One more branch: same framing, `v3` tag | Cannot check the hash at all without the key | One more branch |
| New format | One tag and an envelope | None | A tag, an envelope and a commitment scheme |
| Re-encrypting a row later | Changes its hash, so sealed rows are never re-encrypted (section 3) | Possible | Possible |

H2 is what ADR-0037 left room for. It loses because the log would stop being checkable at all by anyone without the key, and an auditor is exactly that person after a shred. H3 adds a commitment scheme whose only gain over H1 is re-encryption, which K1 does not need.

**What an auditor can still prove after the key is destroyed:** the number of entries, their order and seq numbers, that no entry was added, removed, changed or reordered since the checkpoints and anchors that cover it were signed (integrity of the ciphertext), which entries were pruned and when, the clear header of each entry (time, kind, decision, reason, chain id, lease ids), which entries share a subject, agent, server or tool tag (equality only), and when encryption was turned on and which DEK each entry used.

**What they cannot prove:** anything in the sealed part (who the user was, which agent, which tool, which policy, which arguments digest); that a ciphertext decrypts at all or holds a well-formed record; that the clear header matches the sealed record. The writer bound the two together, but nobody can check that once the key is gone. An auditor who needs the content must check it before the key is destroyed (`attenuo audit verify --open`, which opens every envelope and compares it with its header).

**Enabling is recorded in the chain.** `attenuo store enable-encryption` appends a clear `admin` record (`encryption.enable`) naming the first sealed seq, the DEK ids and the KEK's reference. From that seq on, every entry of that chain must be sealed, except clear `admin` records of a fixed list of tools (`encryption.*`, which hold key ids and never user data); a clear entry after it is a verification failure. `audit_meta` (default chain) and `chain_meta` (tenant chains) store the first sealed seq; the record in the chain is what a verifier trusts.

**The Postgres trigger** gets a second branch: for an envelope, the same SQL framing with `attenuo-audit-entry-v3`, and the same checks of `record_id` and `at` (both are top-level members of the envelope, as they are of a record). The property test that Rust and SQL agree covers both branches.

**Pending records** (Postgres) are sealed when they are written to `audit_pending`, and the same envelope moves into the chain. That keeps the pending delete guard, which compares `record_json` byte for byte (`triggers.sql` lines 309 to 317), unchanged. It is why the associated data (section 4) does not hold the seq: the seq is not known when a pending record is sealed.

### 3. Key hierarchy (K1)

```
customer KMS                attenuo database                    attenuo memory
KEK (one per tenant) --wraps--> DEK rows (encryption_keys) --unwrap--> DEK cache (zeroized)
                    --wraps--> index key row                  --unwrap--> index key cache
```

- **KEK**: the key encryption key, in the customer's KMS (Vault Transit first, section 5) or, for self-hosted encryption at rest, a local key file. attenuo never holds a KMS KEK; it asks the KMS to wrap and unwrap. One per tenant; the default tenant and the platform use the top-level `[encryption]` key.
- **DEK**: a random 256-bit data key made by attenuo (`ring::rand::SystemRandom`), wrapped by the KEK, stored in a new table `encryption_keys (tenant, dek_id, purpose, kek_backend, kek_ref, kek_version, wrapped, check, created_at, node, epoch, retired_at)`. `check` is HMAC-SHA256 of the canonical array `["attenuo-dek-check-v1", tenant, dek_id]` under the DEK itself: after an unwrap, it proves the wrapped blob belongs to this row and tenant even when the KMS takes no associated data. A DEK row is written and committed before the DEK seals anything.
- **One DEK per tenant per writer process**, made at start (or at leadership on Postgres), recorded with the node and leader epoch. A DEK is retired (no new encryptions) after `2^28` encryptions or `[encryption] dek_max_age` (default 24 hours), whichever comes first; the process counts its own encryptions exactly, since no other process uses that DEK. The next DEK is made and wrapped when the current one is half used, so a KMS outage at the rotation point does not stop writes. Retired DEKs stay for reading.
- **The index key**: one random 256-bit key per tenant for the keyed tags (section 6), wrapped by the KEK in the same table (`purpose = 'index'`). It is not rotated with DEKs; a new index key means recomputing every tag, which the plan provides as an offline job.
- **No re-encryption of sealed rows.** A sealed audit row's hash covers its ciphertext, so it is never re-encrypted. Rotating a DEK only changes which key new rows use. Rotating the KEK re-wraps the DEK and index key rows, a few rows per tenant per day, and never touches data rows.
- **KEK rotation.** Rotate in the KMS (a new key version), then `attenuo store rewrap-keys [--tenant]` (or `POST /admin/encryption/rewrap`) asks the KMS to re-wrap every DEK row under the newest version (Vault Transit has a rewrap call that never shows attenuo a plaintext key; the file backend unwraps and wraps). Only then may old KEK versions be disabled in the KMS. The job appends `encryption.rewrap` to the chain with the counts and versions.

**The cache.** Unwrapped keys live in memory in `Zeroizing` buffers and in `ring` key objects.

- An unwrapped key is kept for `cache_seconds` (default 300) after its last successful KMS call, then unwrapped again from its row. The current DEK is checked the same way. So each DEK in use costs one KMS call per `cache_seconds`, and the customer's KMS log shows attenuo's use of their key at that rate.
- When the KMS answers that the key is denied, disabled, destroyed or not found, every cached key of that tenant is dropped at once (section 7).
- When the KMS cannot be reached (timeout, connection refused, `5xx`), cached keys are kept up to `max_unavailable_seconds` (default 900) after the last successful call. After that the tenant's keys are dropped and its reads and writes are refused. attenuo cannot tell an outage from a withdrawal it was not told about, so this bound is also the worst-case time from a withdrawal to the last read (Owner decision 3).
- `ring`'s AES key objects hold the expanded key schedule and do not zeroize it on drop; attenuo zeroizes its own copies. The process should not produce core dumps (the guide says to set the core limit to zero; the plan checks whether `rustix` can mark the process not dumpable without `unsafe`).

**What a KMS outage does**, once the bound above is reached for a tenant:

- Writes that seal (every audit append of that tenant, a new approval, a notice, a lease subject) are refused. Decisions of that tenant are then denied with `audit_error`, as with a full audit log today, and token requests answer `503 encryption_key_unavailable`. Fail closed: a record that cannot be sealed is never written in clear.
- Reads that need content answer `503 encryption_key_unavailable`. `GET /admin/audit` still lists entries, with the clear header and `"content": "key_unavailable"` in place of the record. `attenuo audit verify` (no key) is unaffected.
- Enforcement that reads only clear state keeps working: lease checks, revocation by lease, chain or session (revocation is defensive and its record uses the ADR-0035 slack where it applies; a revocation record that cannot be sealed is handled like one past the slack: the revocation stands, the record is logged without user data and counted).
- Other tenants are not affected.

### 4. The AEAD (N1)

- **Algorithm:** AES-256-GCM from `ring::aead` (`AES_256_GCM`), 96-bit nonce, 128-bit tag. Hardware AES on every target in `deny.toml`'s list, and widely accepted by compliance reviews. The envelope names the algorithm (`alg` is implied by the `sealed` version string), so another can be added later.
- **Nonces:** 96 random bits from `SystemRandom` per encryption. With random nonces, the collision probability stays below 2^-32 while a key encrypts at most 2^32 times; capping a DEK at 2^28 keeps it far below that. Each DEK is used by one process only, so two nodes in an HA pair, a restart, or a standby taking over never share a DEK's nonce space, and no counter has to be kept in the database.
- **Associated data** binds each ciphertext to where it belongs, as canonical JSON:
  - audit record: `["attenuo-seal-record-v1", <tenant or "">, <record id>, <dek id>]`;
  - column value: `["attenuo-seal-value-v1", <tenant>, <table>, <column>, <primary key values...>, <dek id>]`;
  - wrapped key (file backend): `["attenuo-dek-wrap-v1", <tenant>, <dek id>, <purpose>]`.
  A value copied to another row, column, table or tenant fails to open. A record envelope moved to another seq opens (the seq is not in the associated data, because pending records are sealed before their seq exists), but the chain catches it: its hash links to the wrong neighbours, and the signer and `audit verify` refuse it.
- **Why not N2 (counter nonces):** safe only if no DEK is ever used for encryption by a second process or after a restart. A single bug that resumes a DEK from the database repeats nonces, and a repeated GCM nonce leaks the authentication key. Random nonces turn that bug into a negligible risk.
- **Why not N3:** `ring` has neither AES-GCM-SIV nor XChaCha20-Poly1305. A RustCrypto crate would fit the licences in `deny.toml`, but adds a second implementation of AES to review, for a margin N1 already has by limiting DEK use.
- **Key commitment:** AES-GCM does not commit to its key. attenuo never tries several keys on one ciphertext; the envelope names its DEK, so this does not matter here.

### 5. The KMS interface

One trait, in a new small crate `attenuo-kms` that the server and the CLI both use (the CLI needs it for `verify --open`, `export --open`, `rewrap-keys` and `enable-encryption`; Owner decision 5):

```rust
pub trait KeyWrapper: Send + Sync {
    fn backend(&self) -> &'static str;               // "file", "vault"; later "aws-kms", "gcp-kms"
    fn key_ref(&self) -> &str;                       // printable, no secret: path digest, mount/key, ARN
    fn wrap(&self, key: &[u8; 32], ctx: &WrapContext, deadline: Instant)
        -> Result<Wrapped, WrapError>;               // Wrapped = { kek_version, blob }
    fn unwrap(&self, w: &Wrapped, ctx: &WrapContext, deadline: Instant)
        -> Result<Zeroizing<[u8; 32]>, WrapError>;
    fn rewrap(&self, w: &Wrapped, ctx: &WrapContext, deadline: Instant)
        -> Result<Wrapped, WrapError>;               // default: unwrap then wrap
}
```

`WrapError` has a fixed kind: `unavailable`, `timeout`, `bad_response` (the KMS could not be used; keep cached keys within the bound) and `denied`, `not_found`, `disabled` (the key is withdrawn; drop cached keys now). `WrapContext` is the tenant, DEK id and purpose; a backend that takes associated data (AWS encryption context, GCP additional authenticated data, Vault's `associated_data` if it has one) passes its canonical JSON, and every backend is checked by the DEK row's `check`.

**Backends.**

1. **`file`**: a local key file, 32 random bytes in base64, mode `0600`, owned by the server's user, wrapped and unwrapped with AES-256-GCM in process. For encryption at rest without a KMS. The key is in attenuo's memory for the process's life, and shredding means deleting the file and every copy of it. The file must not be on the data volume or in the database's backups; the start refuses a key file in the same directory as the SQLite file, and the guide says why.
2. **`vault`**: Vault Transit with an `aes256-gcm96` key, through `encrypt`, `decrypt` and `rewrap` on `<mount>/{encrypt,decrypt,rewrap}/<key>`. The connection settings and their rules are those of `[issuer.vault]` (ADR-0035): address, `mount`, `namespace`, `token_path` or `token_env`, `ca_pem_path`, `timeout_ms`, `max_attempts`, `https://` except loopback, no redirects, answers bounded, the token never printed, the fail-fast window. The client code moves from `vault_signer.rs` into `attenuo-kms` so the signer and the wrapper share it.
3. **Later: `aws-kms` and `gcp-kms`.** A separate design for a cloud KMS signer is being written in parallel as ADR-0041. The seam: both use the per-cloud client and authentication of `attenuo-kms`, so the signer and the wrapper for one cloud share one connection type and one set of credential rules. The config section names follow the same pattern as Vault: `[encryption.aws_kms]` here, whatever ADR-0041 picks for the signer, with the same field names for the shared connection settings. If ADR-0041 introduces named connections, `[encryption]` takes `connection = "<name>"` instead of its own block. This ADR does not decide anything about cloud authentication.

**Config.**

```toml
[encryption]                     # the default tenant and the platform
backend = "vault"                # "file" or "vault"
cache_seconds = 300
max_unavailable_seconds = 900
dek_max_age_seconds = 86400
# key_path = "/etc/attenuo/kek/kek.b64"     # backend = "file"

[encryption.vault]
address = "https://vault.internal.example:8200"
mount = "transit"
key = "attenuo-kek"
token_path = "/vault/secrets/token"
ca_pem_path = "/etc/attenuo/vault-ca.pem"

[tenancy.encryption]             # every other tenant; platform config only
backend = "vault"
key_prefix = "kek-"              # Transit key "kek-<tenant>", as [tenancy.vault] does for signing keys
# per tenant, for a customer that brings a key of its own in its own namespace:
# [tenancy.encryption.tenants.acme]
# namespace = "acme"
# key = "attenuo"
```

A `tenant.toml` cannot set or name its key (ADR-0039 section 2: keys are placed by the platform), so tenant A cannot point its data at B's key or read B's. A customer who brings a key gives the platform operator its reference and grants attenuo's Vault identity `update` on `encrypt`, `decrypt` and `rewrap` and `read` on the key; the operator writes the reference in the platform config. With tenancy on, either every tenant is encrypted or none is: `[tenancy.encryption]` applies to all tenants.

**Start-up checks**, per tenant, before the server serves anything: read the KMS key's metadata and refuse a key of the wrong type or one marked exportable (Vault: `type` must be `aes256-gcm96`, `exportable` false); unwrap the newest DEK and the index key and check their `check` values (proves this is the KEK that wrapped them, not just a KMS that answers); wrap and unwrap a fresh DEK (proves the round trip); refuse a `file` key in the database's directory or open to others. A failure names the tenant, the backend, the key reference and the kind, never a token or key. A tenant whose key fails at start is not loaded (its routes answer as for a disabled tenant) unless it is the default tenant, whose failure stops the start.

**What is logged and audited.**

| Event | Server log | Metric | Audit record (clear, in the tenant's chain) | KMS log |
|---|---|---|---|---|
| DEK made | info: tenant, dek id, key ref, KEK version | `encryption_deks_created_total` | `encryption.dek_created` (dek id, KEK ref and version, node, epoch) | one wrap |
| Key unwrapped (cache fill or refresh) | debug | `encryption_kms_requests_total{backend,op,result}`, duration | none (too frequent) | one decrypt |
| KMS unreachable | warn when it starts and when it ends | `encryption_kms_failing{tenant}`, `encryption_keys_cached{tenant}` | `encryption.key_unreachable` when the bound is reached, `encryption.key_restored` after | |
| Key withdrawn (denied, disabled, not found) | error: tenant, kind | same | `encryption.key_withdrawn` | the refused call |
| Rewrap job | info: counts | | `encryption.rewrap` | one rewrap per DEK |
| Keys forgotten by an operator | warn | | `encryption.forget` | |
| Encryption enabled | info | | `encryption.enable` | |

These records hold key ids, references, versions and counts, never user data, so they are written in clear even when no DEK can be used. They are the fixed list of clear tools a sealed chain allows (section 2).

### 6. Search and indexes

Filters on sealed fields keep working through **keyed tags**: `HMAC-SHA256(index key, ["attenuo-tag-v1", field, value])`, hex, the first 32 characters, prefixed `t1:`. The tag goes in the column the filter already reads, so the SQL does not change: the server computes the tag of the filter value and matches it. `matches` in Rust stays the authoritative check after the record is opened (`crates/attenuo-audit/src/query.rs` lines 50 to 80).

| Query | Where | Field | With encryption | Leak |
|---|---|---|---|---|
| `GET /admin/audit?subject=` | `entries_matching` (`sqlite/log.rs` around line 2484), `by_subject` | `originating_subject` | tag | equality: rows of one user can be grouped; a tag can be tested only with the index key |
| `?agent=` | `agents LIKE` | `agents` | JSON list of tags | as above, per agent |
| `?server=`, `?tool=` | equality | `server`, `tool` | tag | as above |
| `?lease=`, `?chain_id=` | `leases LIKE`, equality | `leases`, `chain_id` | clear | random ids, clear in `leases` anyway |
| `?kind=`, `?decision=`, `?reason=`, `since`, `until` | equality, time | clear header | clear | counts and times of allows, denies and reasons |
| first matching admin record (`first_entry_after`, by kind, tool, decision) | `sqlite/log.rs` around line 2627 | `tool` | tag of the fixed admin tool name | none beyond the above |
| issuance records of a run | by `chain_id` and `kind` | | clear | |
| identical-retry approval lookup | `approvals_call_idx (chain_id, call_hash, state)` | `call_hash` | tag | equality within a run only |
| revoke by user, lease tree by user | `lease_subjects (subject)` | `subject` | tag | equality |
| end every console session of a subject | `console_sessions (issuer, subject)` | `subject` | tag (platform index key) | equality |
| action search (`POST /access/v1/search/action`) | policy engine, no stored data | | unchanged | |

Rejected for these fields: S2 (decrypt and scan every row in the time window) is the zero-leak choice, but a console filter over a month of a busy log would open millions of records per query; it stays the fallback for fields with no tag (for example, filtering by `policy_ids` if that is ever added). S3 (keep names clear) leaks exactly what BYOK customers ask to hide: which user did what. Tags in a separate, deletable table were considered: they could be dropped at shred time, but they cost several extra rows per record (one per agent and lease) and new SQL for every filter; the index key is shredded with the KEK anyway, after which the tags are random labels that show equality and nothing else.

### 7. Crypto-shredding

**What "destroyed" means.** A tenant's data is shredded when no copy of its KEK can be used any more and no unwrapped DEK or index key exists anywhere. Operationally, any one of these starts it:

1. the customer destroys the KEK in the KMS (Vault: allow deletion and delete the key, or trim every version; a cloud KMS: schedule deletion, which takes effect after the KMS's waiting period);
2. the customer withdraws attenuo's access (revokes the policy or the token) or disables the key;
3. the platform runs `attenuo tenant shred <tenant>` (offline) or `POST /admin/tenants/{tenant}/shred` (platform admin, step-up), which forgets the tenant's cached keys on every node, deletes its `encryption_keys` rows, and disables the tenant. This does not need the customer's KMS and also defeats a KEK later restored from a KMS backup, for this database (not for older database backups, which still hold the wrapped DEKs).

attenuo learns of 1 and 2 at its next KMS call, at most `cache_seconds` later, and drops the tenant's keys on every node that calls; if the KMS is unreachable, at most `max_unavailable_seconds` after the last good call. `POST /admin/tenants/{tenant}/encryption/forget` drops cached keys at once without waiting (the customer can ask the operator to run it right after withdrawing). For the `file` backend, attenuo re-reads the key file every `cache_seconds` and treats a missing file as withdrawn.

**Complete shredding needs the KMS side too.** A KMS keeps its own backups and snapshots (Vault storage snapshots hold Transit keys). Destroying a key is only final once the KMS's backups that hold it are gone. That is the customer's or the KMS operator's job; the guide says so.

**What remains readable after shredding**, by anyone holding the database or a backup: the clear fields of section 1 (times, kinds, decisions, reasons, chain and lease ids, the tags as equality labels, lease and approval structure, expiry times, counters and HMACs, configured upstream names and resource URLs in the lease tables), the KEK reference and DEK ids, and every row written before encryption was enabled for that tenant.

**What shredding does not reach**, stated plainly:

- **Copies exported in the clear.** SIEM sinks receive records opened (ADR-0036 lines carry the plaintext record). `attenuo audit export --open` writes plaintext. Approval and lease notices go to webhooks in clear. OpenTelemetry spans carry server, tool, decision, reason, chain id and a subject digest (`telemetry.rs`). Server log lines can carry subjects and tool names in error messages. None of these are recalled by destroying a key. To keep a SIEM copy shreddable, a sink can be set to `content = "sealed"`: it then receives the envelope instead of the record, with the v3 hashes, so the receiver can check the chain and a holder of the key can open it later; `content = "both"` sends both. The default stays `"opened"`, since a SIEM that cannot search is rarely wanted (Owner decision 4).
- **Plaintext written before encryption was on**, unless the history is pruned and its archive sealed (section 8).
- **Old copies inside the database files.** SQLite keeps deleted and overwritten pages in free pages and the WAL until they are reused; Postgres keeps dead row versions until `VACUUM` and keeps WAL segments and base backups for point-in-time recovery. Rows sealed from the start never existed in clear there. Rows sealed later by the migration job (section 8) did. With encryption on, SQLite runs with `PRAGMA secure_delete = ON`, and the guide covers `VACUUM` and WAL archives.
- **Process memory and caches** until the keys are dropped and the memory reused: the DEK cache, `ring`'s key schedules, policy and rate-limit tables keyed by subjects, request buffers.
- **Checkpoints and anchors** that went to `[audit.sink]`: they hold no content, so nothing to shred.
- **Backups**: hold ciphertext and wrapped DEKs, so they are shredded with the KEK, which is the point. A backup taken before encryption was on is plaintext.

**Archives.** A prune archive of sealed rows holds the envelopes as they are, and carries the wrapped DEKs its entries use, so it can be opened later with the KEK alone and is shredded with it. Its digest is in the signed anchor as today.

**Reading after a shred.** Every route that needs content answers `410 encryption_key_withdrawn` for that tenant; the audit list answers the clear header with `"content": "key_withdrawn"`; `audit verify` without `--open` passes. A shredded tenant writes nothing more: it is disabled.

### 8. Migration, schema and cost

**Schema** (numbers are the next free ones when the work lands; main is at 17):

- `S+1`: `encryption_keys` (above) and `encryption_state (tenant, enabled_from_seq, values_sealed_at, index_key_id)`, on SQLite and Postgres, empty. Row-level security on Postgres for both (they have a `tenant` column), as ADR-0039 section 7.
- `S+2`: no new column for sealed values; the Postgres trigger function gets the v3 branch; `audit_meta`'s record format gate (`min_reader_version`, ADR-0037 section 9) is raised by the first sealed record, so an older binary refuses to start rather than misread an envelope. SQLite's schema version does the same job there (`SchemaTooNew`).

**Turning it on for an existing store.**

- **New rows (default).** `attenuo store enable-encryption [--tenant <t>]`, offline on SQLite and with the leader stopped on Postgres, checks the KMS, makes the first DEK and the index key, and appends `encryption.enable`. Every row written after it is sealed. Rows before it stay as they are and keep verifying as version 2.
- **Lease-store tables: a re-seal job.** These rows are not hashed, so `attenuo store seal-existing` (online, in batches, resumable) seals the clear values of `approvals`, `notice_outbox`, `lease_subjects`, `hop_limits`, `leases.revoke_reason` and `console_sessions`, and sets `values_sealed_at`. After that a clear value in a sealed column is refused as corrupt on read, so a database writer cannot slip plaintext back in unnoticed. Most of these rows expire within hours or days anyway.
- **Audit history: prune it, then seal the archive.** Sealed audit rows cannot be made from history without changing every hash, and with it every checkpoint and anchor already shipped. So history is not re-encrypted. To put old records under the key, prune up to the `encryption.enable` record (ADR-0015) and write the archive with `seal_archive = true`: each line is sealed as a value (associated data: the archive's anchor and line number), the wrapped DEKs travel in the archive, and the archive digest in the signed anchor covers the sealed file. A deployment that must keep its history in the database stays with clear history and says so.

**Downgrade.** Enabling is one-way for the audit chain: sealed rows need a binary that knows envelopes, and they cannot be turned back into version 2 rows. `attenuo store disable-encryption` stops sealing new rows (and records `encryption.disable`), but reading the sealed history still needs the key and this binary. `attenuo audit export --open` makes a plaintext copy for anyone who has to leave.

**Import.** `attenuo store import` (SQLite to Postgres) and `attenuo tenant import` copy envelopes and `encryption_keys` rows as stored; they verify the source chain without the key, and check that the target's KEK can unwrap the copied DEKs before they commit.

**Cost to measure** (plan PR 13): an append with one AES-GCM seal of about 1 KiB, four tag HMACs and the base64 envelope (expected to be microseconds, far below the commit); row size (an envelope adds about a third for base64 plus about 60 bytes); `GET /admin/audit` with opening; one KMS round trip per DEK per `cache_seconds`; start-up time with many tenants (one unwrap each, run in parallel with a bound); and the decisions per second of the capacity benchmark with and without encryption on SQLite and Postgres.

### 9. Threat model

New attacker capabilities, after A9 and A10 of ADR-0039, to be added to the [threat model](../spec/threat-model.md#attacker-capabilities) when the first sealing PR lands:

- **A11. A database credential holder**: holds the runtime login, a read replica, a SQL injection, or the DBA's access, and reads the tables.
- **A12. A backup or disk thief**: holds a database backup, a volume snapshot, a WAL archive, a prune archive or a stolen disk, offline.
- **A13. The host operator**: root on the attenuo host, or anyone who can read its memory, its files and its environment, while the server runs.
- **A14. The KMS operator**: controls the customer's KMS, or the platform's Vault in a self-hosted deployment.

| | Covered | Not covered |
|---|---|---|
| A11 | Sealed content of every row written after enabling; tags cannot be reversed without the index key | The clear fields and equality of tags; rows from before enabling; enforcement state integrity (the database stays inside the trust boundary for integrity, ADR-0037 section 8); a login that also reaches the KMS |
| A12 | Everything sealed, as long as the KEK is not in the same backup (a `file` key next to the database protects nothing, so the start refuses the same directory); after a shred, permanently | Plaintext history, free pages and WAL of rows sealed late, backups taken before enabling |
| A13 | Nothing while the server runs: they can read cached DEKs, the KMS token, and ask the KMS to unwrap. What remains: every unwrap is in the KMS's log, withdrawal stops their access within the bound, and they never hold the KEK itself (except with the `file` backend) | Anything they copied before the withdrawal |
| A14 | Alone, nothing to read: the KMS never sees the database. The DEK `check` values and the start-up unwrap of existing DEKs refuse a KMS that answers with a different key | With the database too, everything (that is the trust placed in the KMS). They can destroy the key, which is a denial of service of that tenant by design. A KMS reached without `ca_pem_path` is only as trusted as the web PKI |

**For a hosted service**, say it plainly to customers: BYOK gives the customer a kill switch, a log of every use of their key, and protection of everything at rest from the database, backups and replicas. It does not hide the data from the service while it runs: the service must read the data to enforce and show it, and whoever controls the running service (A13) can read what passes through it.

## Consequences

- Good, because the database, its backups, replicas and archives hold ciphertext, and destroying one tenant's key makes that tenant's data unreadable without touching the others.
- Good, because the chain keeps verifying, fully, without the key and after a shred, with no change to checkpoints, anchors or the signer.
- Good, because only `ring`'s AES-256-GCM, HMAC and random source are used, and the KMS only wraps keys.
- Good, because encryption at rest with a key file comes first and is useful on its own.
- Bad, because some metadata stays clear by design (times, kinds, decisions, reasons, ids, tag equality), and copies already exported in clear are not recalled.
- Bad, because the KMS joins the availability path: after `max_unavailable_seconds` without it, a tenant's decisions are refused.
- Bad, because enabling is one-way for the audit chain, and history from before is only covered by pruning it into a sealed archive.
- Neutral, because a new entry hash construction (v3) and envelope format must be added to `attenuo audit verify`, both SDK verifiers and the Postgres trigger.

### Confirmation

Known-answer tests for the envelope, the tags and the hash v3 (computed apart, as `chain.rs` does for `genesis_v2`); a property test that Rust and the Postgres trigger compute the same v3 hash; the conformance suite run with encryption on for every store; a golden log written before the change that verifies byte for byte after every PR; a sealed log that verifies with no key and after its key file is deleted; cross-tenant cases where a value copied from tenant A to B fails to open and A's shred leaves B readable; tests against the fake Vault for every `WrapError` kind and the cache bounds, using a test clock, not sleeps; the hand-made mutations listed in the plan, each caught by a named test.

## Pros and Cons of the Options

- **H1** verifies without the key, no guess testing; sealed rows are never re-encrypted. **H2** no new format; unverifiable without the key and open to guess testing. **H3** verifiable and allows re-encryption; a commitment scheme to design and review for a gain K1 does not need.
- **E1** per tenant and per value, shreddable alone, verifiable; changes every store write path. **E2** no code; one key for the whole database, no per-tenant shredding, the KMS never involved, and the chain unaffected only because nothing is hidden from the database engine. It is still worth recommending under E1 as defence in depth. **E3** simple; nothing protects the live database or replicas.
- **K1** one KMS call per DEK per cache period; keys in memory for that period. **K2** no key ever in memory; a KMS round trip per value, on every decision and every read, and a KMS outage stops everything at once. **K3** no KMS calls; the KEK itself in memory, so no kill switch and no KMS log.
- **N1** robust to restarts and HA, a use cap. **N2** no cap; one resumption bug repeats nonces. **N3** misuse-resistant; a new crypto crate.
- **S1** filters work, equality leaks. **S2** no leak; scans that do not scale. **S3** no work; the names stay clear.

## More Information

Related: [ADR-0015](0015-audit-retention.md), [ADR-0030](0030-upstream-credentials.md), [ADR-0035](0035-external-signer.md), [ADR-0036](0036-audit-export-to-siem.md), [ADR-0037](0037-postgres-and-high-availability.md), [ADR-0039](0039-multi-tenancy-and-console-sso.md), [customer-held keys plan](../design/byok-plan.md), [backup and restore](../guides/backup-restore.md), [threat model](../spec/threat-model.md). ADR-0041 (cloud KMS signer) is being written in parallel; section 5 says what the two share.

### 10. Out of scope

- Encrypting configuration files, policy files or the issuer key file (the issuer key has ADR-0035).
- Searching sealed content beyond equality tags (ranges, prefixes, full text).
- Hiding access patterns, row counts or timing from the database.
- Protecting data from the running service (A13).
- Per-user keys (shredding one user's records inside a tenant). The same envelope could carry a per-user DEK later, but subjects are not known for every record kind.

### 11. Owner decisions

1. **What the chain hashes.** Recommended: **H1**, hash the envelope (section 2), which revises ADR-0037's "the hash covers the canonical plaintext" for sealed chains.
2. **The clear set.** Recommended: keep `kind`, `decision`, `reason`, `at`, `chain_id` and `leases` clear and tag subject, agents, server and tool (section 1 and 6). The stricter choice seals `decision` and `reason` too and filters them by scanning.
3. **The cache bounds.** Recommended: `cache_seconds = 300` and `max_unavailable_seconds = 900`, configurable down to 30 seconds and up to one hour. Shorter means a withdrawal bites sooner and a KMS outage stops a tenant sooner.
4. **What SIEM sinks get once encryption is on.** Recommended: `content = "opened"` by default, with a start-up warning per sink that its copies are outside shredding, and `"sealed"` and `"both"` available.
5. **Where KMS clients live.** Recommended: a new crate `attenuo-kms` (an amendment to ADR-0004's layout), holding the Vault client moved out of `vault_signer.rs` and later the cloud clients ADR-0041 needs, so the CLI can open sealed data offline. The other choice keeps clients in `attenuo-server` and makes the CLI ask a running server, which does not work for an offline restore.

### Facts used from memory, not verified

The PRs that rely on these must check them against the vendor documentation:

1. Vault Transit `aes256-gcm96` keys support `POST <mount>/encrypt/<key>` (`plaintext` in base64), `decrypt` and `rewrap`, return ciphertext as `vault:v<n>:<base64>`, and `rewrap` returns the newest version without showing the plaintext. Whether `encrypt` and `decrypt` take an `associated_data` parameter, and from which version, is not known; the design does not depend on it.
2. A Transit key is deleted only after its config sets `deletion_allowed`; `min_decryption_version` and `trim` remove old versions; Vault storage snapshots hold Transit keys.
3. AWS KMS `Encrypt`/`Decrypt`/`ReEncrypt` take an encryption context that is bound as associated data; `ScheduleKeyDeletion` waits 7 to 30 days; a disabled key refuses `Decrypt`.
4. Google Cloud KMS `encrypt`/`decrypt` take `additionalAuthenticatedData`; destroying a key version is scheduled, with a default wait of about 30 days.
5. `ring` 0.17's `aead::LessSafeKey` does not zeroize its key schedule on drop.
6. With random 96-bit nonces, NIST SP 800-38D limits one GCM key to 2^32 encryptions for a collision probability below 2^-32.
7. SQLite's `secure_delete` overwrites deleted content in the database file but not in a WAL file already written; Postgres keeps dead tuples until `VACUUM`.
