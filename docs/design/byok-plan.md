# Customer-held encryption keys: plan

- Status: proposed, with [ADR-0040](../decisions/0040-customer-held-encryption-keys.md). PR 1 (the sealing primitives), PR 2 (the key wrapper crate) and PR 3 (the schema) are built; nothing else is. Revised after review on 2026-12-09.
- Date: 2026-12-09. Base: `main` at a5861082 (schema 17).
- Shape: stored content sealed with AES-256-GCM under per-process data keys (DEKs), wrapped by a key encryption key (KEK) per tenant held in a local file or the customer's KMS; the audit chain hashed over the sealed envelope (entry hash v3), whose header is bound as associated data; DEK commitments in the chain; keyed tags for filters; off by default.
- Builds on: [ADR-0035](../decisions/0035-external-signer.md) (the Vault client), [ADR-0037](../decisions/0037-postgres-and-high-availability.md) (Postgres, record format gate), [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) and the [multi-tenancy plan](multi-tenancy-plan.md) (tenant column, tenant chains, platform-placed keys).

Section 1 lists what each PR touches, read from the code. Section 2 lists the rules every PR keeps. Section 3 is the plan. The reasons are in the ADR. The plan assumes the ADR's recommended answer to each owner decision; a different answer to decision 1 (what the chain hashes) changes PR 5, and to decision 5 (where KMS clients live) changes PR 2 and PR 9.

## 1. Inventory

| Value | Where today | Becomes | PR |
|---|---|---|---|
| Audit record | `record_json` of `audit` and `tenant_audit` (`crates/attenuo-audit/src/sqlite/schema.rs` lines 11 to 38) | the sealed envelope, hash v3 | 5 |
| Entry hash | `compute_entry_hash`, `entry_hash_from_json` (`crates/attenuo-audit/src/log.rs` lines 60 to 95) | a v3 branch | 5 |
| Chain triggers (Postgres) | `audit_chain_check` (`crates/attenuo-audit/src/postgres/triggers.sql` lines 154 to 215) and the `tenant_audit` trigger (`crates/attenuo-audit/src/postgres/tenant_chains.sql` lines 205 to 230) | a v3 branch in both | 3 (DDL), 5 (used) |
| Pending checks (Postgres) | `audit_pending_check` and `audit_pending_delete_guard` (`crates/attenuo-audit/src/postgres/tenant_prune.sql` lines 36 to 66) | the insert check reads `tenant` and `id` from the envelope; the delete guard unchanged | 3, 5 |
| Hash construction marker | `audit_meta.entry_hash` (`crates/attenuo-audit/src/postgres/migrations.rs` line 256), compared at open and takeover (`postgres/log.rs` line 345) | plus `entry_hash_sealed`, migration-only | 3 |
| Record id | index, not unique (`migrations.rs` line 239; `tenant_chains.sql` line 63) | unique per chain | 3 |
| Column cross-check | `entry_from_columns` (`log.rs` lines 120 to 200) | columns against the header without the key; record against the header with it | 5 |
| Checkpoint signer | the signer pass (ADR-0035 amendment, items 5 and 13) | opens each sealed entry, checks commitment and id uniqueness | 5 |
| Filters | `EntryFilter` (`crates/attenuo-audit/src/query.rs`), `entries_matching`, `by_subject`, `first_entry_after` (`crates/attenuo-audit/src/sqlite/log.rs` around lines 2484, 2627 and 2934) and the Postgres equivalents | filter values turned into tags under each index key of the range | 5 |
| Approvals, notices, subjects, limits, revoke reason, console sessions | `sqlite/schema.rs` lines 77 to 138; `crates/attenuo-server/src/notify.rs` around line 980; `migrations.rs` lines 445 to 458 | sealed values, tags for `call_hash` and `subject` | 6 |
| HMAC keys | `budget_meta` (`sqlite/schema.rs` lines 171, 188, 216), runtime role `SELECT` only (`migrations.rs` around line 1561) | wrapped by the platform KEK at enable (as the schema owner); per-tenant keys for new encrypted tenants | 7, 11 |
| Sink blind keys | `blind_key BYTEA CHECK (length = 32)`, immutable by trigger (`migrations.rs` lines 352 to 374, 590 to 613) | optional, with `blind_key_wrapped` for sinks made after enabling | 3, 13 |
| Backup | page-copy backup API (`crates/attenuo-audit/src/sqlite/backup.rs` around line 312) | `VACUUM INTO` when encryption is on | 13 |
| Vault client | `crates/attenuo-server/src/vault_signer.rs` | moved to `attenuo-kms` | 9 |
| Tenant key placement | `crates/attenuo-server/src/tenancy/keys.rs` lines 13 to 22 | `[tenancy.encryption]` alongside | 11 |
| SIEM lines, exports, archives | `crates/attenuo-server/src/audit_export/wire.rs`; `crates/attenuo-audit/src/export.rs` line 51; `crates/attenuo-server/src/auto_prune.rs` lines 30 to 45 | envelopes as stored (reproducible); `content` per sink; key bundle apart | 8 |

## 2. Rules for every PR

- Independently mergeable. With `[encryption]` absent, behaviour is unchanged and the existing suites pass with no edits other than added cases.
- **One schema PR.** All DDL is in PR 3, one migration. Only one schema-changing PR may be in flight in the repository, and the multi-tenancy plan's schema work goes first; PR 3 takes the next free number when it lands. A later need for DDL is a new, separately ordered PR, not an edit of PR 3.
- `[encryption]` and `[tenancy.encryption]` are refused at start until the PR that makes them work (PR 7 for the default tenant and `file`, PR 9 for `vault`, PR 11 for tenants). Tests turn sealing on through a test-only constructor.
- `Refs: ADR-0040` in each commit.
- **Golden logs.** A golden SQLite log of the current release and a golden tenant chain verify, read and export byte for byte after every PR. From PR 5 on, a golden sealed log (fixed key and nonces through a `testing` hook) verifies with and without the key after every later PR.
- **Published vectors.** From PR 1, `crates/attenuo-audit/tests/vectors/sealed-v1.json` holds envelopes, associated data, tags, commitments, HKDF outputs and v3 hashes for fixed inputs; the Rust tests, both SDK verifiers and the Postgres property test read the same file.
- **No sleeps.** Cache and KMS bounds are tested with an injected clock and the fake KMS's hooks.
- **No key-shaped literals.** Keys, tokens and ciphertexts in tests are made at run time; the vector file is generated by a test from seeds and checked, not hand written.
- **Mutation checks.** Each PR lists hand-made mutations and the test each fails; applied and reverted locally, never committed. The standard set:
  1. write a value in clear where it should be sealed;
  2. drop one element of the associated data (a header field, tenant, table, column, row key or DEK id);
  3. reuse a fixed nonce;
  4. accept a value without its tag check, or compare a header field and ignore the record;
  5. use the default tenant's key where the request's tenant's belongs;
  6. keep a cached key after a key-level refusal;
  7. hash the record instead of the envelope;
  8. use the DEK itself as the AEAD key (skip HKDF), or skip the commitment check.
- **Security-critical PRs** (marked) get their own review pass under `docs/research/`, linked from `docs/status.md`.
- New store trait methods get a conformance case; the coverage test fails otherwise.

## 3. Phased plan

```
PR 1 --> PR 2 --+--> PR 4 --+--> PR 5 --+--> PR 7 --+--> PR 8
PR 3 -----------+           +--> PR 6 --+           +--> PR 9 --> PR 10
(PR 3 after the tenancy schema PRs)                 +--> PR 11 --> PR 12
                                                    +--> PR 13
PR 14 after PR 7, again after PR 9 and PR 11. PR 15 after PR 9 and ADR-0041.
```

PR 1 to PR 7 give encryption at rest with a local key file for a single-tenant deployment, useful alone. PR 9 adds Vault; PR 11 and PR 12 give per-tenant keys and shredding. PR 6 needs only PR 1's tags and PR 4's key ring, not PR 5.

### PR 1. Sealing primitives and test vectors. Security review.

- **Scope.** `attenuo_audit::seal`: the record envelope with its full header (`tenant`, `leases` and the four tags included), the value envelope, canonical JSON; HKDF-SHA256 (`ring::hkdf`) from a DEK to an AEAD key and a commitment key; the commitment; AES-256-GCM with a random 96-bit nonce from `SystemRandom`; the associated data of ADR-0040 sections 2 and 5 (the whole header for a record); keyed tags with the index key id. Two key types: `SealingDek` (made in this process, counts encryptions, refuses past 2^28, has `seal`) and `OpenOnlyDek` (from a row, no `seal`). Both zeroize, print `[redacted]`. The vector file and a `testing` hook for fixed nonces.
- **Tests.** The vectors, computed apart from the code under test. Round trips. Opening fails after a change to any header field, the tenant, table, column, row key, DEK id, nonce, ciphertext or tag. A commitment of another key fails. The use cap refuses at 2^28. `OpenOnlyDek` has no way to seal (a compile-fail test).
- **Mutations.** Standard 2 (each header field in turn), 3, 4, 8. Drop the cap: the cap test fails.
- **Must not break.** Nothing uses it.
- **As built.** `crates/attenuo-audit/src/seal.rs`; the vectors in `crates/attenuo-audit/tests/vectors/sealed-v1.json`, made by `tests/seal_vectors.rs`, with envelopes that must not parse and envelopes that must not open, each with its error; and `scripts/check-seal-vectors.py`, which checks the whole file again with another AES-GCM and HKDF implementation and its own strict parser. CI runs it (job `seal-vectors`, with `cryptography` pinned by hash in `scripts/seal-vectors-requirements.txt`) when the sealing code, the vectors or the script change, and on every push to main. The written pass is [security review pass 21](../research/security-review-2026-12-09-pass21.md). Where the ADR left a detail open, the stricter reading was taken (the ADR's amendment of 2026-12-09 records the ones that change its text):
  1. HKDF info is the canonical JSON of `[label, tenant, id]`, as the committed message is; salt empty; each output 32 bytes.
  2. A commitment is a `Commitment` (64 lowercase hex characters when written), checked in constant time. `OpenOnlyDek` and `IndexKey` are only built by checking one, so a key read from a row cannot be used unchecked.
  3. The index key is never used as a key itself. HKDF gives it a tag key (`["attenuo-index-tag-v1", tenant, ix]`) and a commitment key (`["attenuo-index-commit-v1", tenant, ix]`), so the same bytes under another tenant or epoch give other tags and another commitment.
  4. The `field` of a tag is the header member's name: `subject` (the record's `originating_subject`), `agents` (one tag per agent), `server`, `tool`.
  5. A record with no `tenant` is sealed and opened only under keys of the tenant `default`; a record that names `default` is refused when sealing, and an envelope whose `tenant` is `default` or not a tenant name is refused when parsing; the record, the DEK and the index key must name the same tenant.
  6. Envelopes are parsed strictly: exactly their members, canonical bytes, base64url without padding that encodes back to the same text, a 12-byte nonce, `ct` (ciphertext, then the 16-byte tag) of at least 16 bytes, and lowercase tags. `chain_id` and `tenant` are present only when the record has them.
  7. The value envelope is the object `{"ct", "dek", "nonce", "sealed"}`. Row key values keep their type in the associated data: text as JSON strings, integers as JSON numbers, so `"1"` and `1` are different cells. Integers are limited to plus or minus 2^53.
  8. DEK and index key ids are 1 to 64 of `A-Z a-z 0-9 - _`; tenants are valid tenant names, `default` or `platform`; table and column names are `a-z 0-9 _`.
  9. The opened plaintext must be the record's canonical JSON, as clear rows must be today. The module zeroes the plaintext it holds as bytes: the buffer a record or value opens into (on the refusal paths too; `open_value` returns it as `Zeroizing`), the canonical JSON a record is sealed from, and the re-encoding that opening compares with. It does not zero the `DecisionRecord` that `open_record` returns or the one passed to `seal_record`, the canonical JSON encoder's intermediate tree and any buffer it outgrows, or the JSON parser's scratch space; those are ordinary heap memory.
  10. Key bytes go in and out as `KeyMaterial`: on the heap, zeroed when dropped, printed as `[redacted]`, with no `Clone`, comparison, `Display` or serialization, read only through `expose()`.
  11. An encryption is counted before its nonce is drawn. So a failure of the random source still uses up one count, and an encryption refused at the limit is not counted. `seals_used` is there for rotation at half use.
  12. `entry_hash_sealed` (hash v3) is a function of the module so that the vectors hold v3 hashes from the start (section 2); nothing calls it yet.
  13. There is no fuzz target; a property test checks that no one-byte change to a stored envelope opens.

### PR 2. `attenuo-kms`, `KeyWrapper` and the `file` backend. Security review.

- **Scope.** New crate `attenuo-kms` (ADR-0004 amended in the PR) with `KeyWrapper` and `WrapError` in three classes (service, credential, key). The `file` backend (ADR-0030 file rules). `KeyCache` per tenant: `cache_seconds`, `max_unavailable_seconds`, measured on `CLOCK_BOOTTIME` through `rustix` and also on the wall clock, drop on key-class errors only, zeroize on drop, a bounded size (`max_cached_keys`). The `file` backend re-reads its file every `cache_seconds`; a missing or changed file is a key-class error. Check whether `rustix` can mark the process not dumpable without `unsafe`, and do it if so.
- **Tests.** Round trip; wrong context fails; bad key files refused without key bytes in the message. Cache: a hit makes no call; a refresh makes one; key-class drops only that tenant; service- and credential-class keep keys until the bound; the bound holds across a simulated suspend (the boot clock moves, the monotonic one does not) and a wall-clock jump; a good call after an outage restores.
- **Mutations.** Standard 6. Treat `credential_refused` as key-class: the shared-credential test (two tenants keep their keys) fails. Measure on `Instant`: the suspend test fails.
- **Must not break.** `cargo deny`: no new external dependency.
- **As built.** `crates/attenuo-kms` (ADR-0004 amended), depending on `attenuo-core` only; tests in `tests/file_backend.rs`, `tests/key_cache.rs`, `tests/constructors.rs` and `tests/not_dumpable.rs`, with a fake key service and a hand-moved clock behind its `testing` feature. Nothing in attenuo uses it and `[encryption]` is still refused at start. The written pass is [security review pass 22](../research/security-review-2026-12-09-pass22.md). Choices where the ADR left a detail open (the ADR's amendment of 2026-12-09 records the ones that change its text):
  1. The trait is the ADR's: `backend`, `key_ref`, `wrap(&[u8; 32], &WrapContext, Instant)`, `unwrap` returning `Zeroizing<[u8; 32]>`, `rewrap`. A `WrapContext` is a checked tenant (a tenant name, `default` or `platform`), a key id (1 to 64 of `A-Z a-z 0-9 - _`) and a `KeyPurpose` (`dek` or `index`). A `Wrapped` is the KEK version and the backend's bytes. The bytes meet `attenuo_audit::seal` as plain arrays (`KeyMaterial::expose` in, `KeyMaterial::from_bytes` out), so neither crate depends on the other.
  2. `WrapError` is a kind and a sentence. The kinds are the ADR's seven plus `unwrap_refused` (key class): a wrapped key that does not unwrap under this KEK and context. So one changed key row drops the tenant's cache (SR-148, accepted).
  3. The `file` backend wraps under HKDF-SHA256 of the KEK (salt empty, info `attenuo-kek-file-wrap-v1`), never the KEK itself; the associated data is `["attenuo-dek-wrap-v1", backend, kek_version, tenant, key_id, purpose]`; a wrapped key is nonce, encrypted key and tag (60 bytes), KEK version 1. Nonces are random; every node shares the derived key for the KEK's life, which the number of wraps (a few per tenant per start and per day) keeps far inside AES-GCM's limits.
  4. The key file: a regular file read in one bounded read of at most 1024 bytes, opened without blocking, owned by the server's account with no group or other bits (`0600`, `0400`), or by root with at most group read (`0640`, `0440`), no setuid, setgid or sticky bit; then the base64 of 32 bytes in the standard alphabet with padding, one newline at most, not all zero. Missing (or a path through a non-directory, or a link loop) is `key_not_found`; anything else wrong with the file is `key_denied`; another system error is `unavailable`. Messages name the file and the rule, never its text. On a system without Unix owners and modes the backend is refused.
  5. The file is read at every wrap, unwrap and rewrap, outside any lock, and compared in constant time with the key read at start; the deadline is checked before and after the read, and a read that hangs in the OS is not interrupted. A file that is gone or holds another key is `key_not_found` until the first key is back; another key is never taken up. A read refused for the file's contents or a file rule is made once more at once, so a file rewritten in place and read half written does not drop keys; operators replace the key file atomically (rename), which the docs say (SR-165).
  6. The cache: a key is fresh for `cache_seconds` from the start of its last good call, and a hit must match the tenant, id, purpose and the wrapped key it came from (a digest of backend, KEK reference and version, bytes). On a service- or credential-class error the key is returned until `max_unavailable_seconds`, then dropped; a key-class error drops every key of the tenant. Each bound is the larger of the boot clock's time and the wall clock's move either way (`ClockReading::since`). `cache_seconds` and `max_unavailable_seconds` are 30 to 3600 with the second at least the first; `max_cached_keys` is per tenant, at least 1, least recently used dropped first. A cached key knows up to four wrapped rows: a good call with a new row that gives the same key bytes (compared in constant time) adds the row and keeps the key's serial, and `adopt(ctx, old, new, wrapper)` adds a rewrapped row without a call (SR-162). `unwrap` returns a `KeyHandle` that carries the cache's id, its tenant's generation and its key's serial. The generation changes only on a withdrawal or a forget; the serial is given when a key enters the cache. A handle is current while the cache, the generation and the serial all match and the key is inside its bound, so one key reaching its bound, pushed out or replaced ends only its own handles (SR-163, SR-164). `with_key` runs a closure on the key only while the handle is current, the way to use a kept key; `is_current` says whether it is; `expose` is for immediate use in the same request. A call that started before a drop neither caches its key nor clears the failing state (SR-146). `sweep` drops expired keys without a call, for a timer; `forget_tenant` drops a tenant's keys now and clears its failing state; `cached_keys`, `tenants` and `failing` are there for the metrics. A tenant with no key, no failure and no call under way is forgotten; a guard takes a call back when the backend panics (SR-166).
  7. The boot clock is `CLOCK_BOOTTIME` through `rustix` on Linux and Android and `CLOCK_MONOTONIC` on macOS and iOS (which counts sleep there); elsewhere `Instant`, with the wall clock check as the only guard against a suspend.
  8. Not dumpable: `rustix::process::set_dumpable_behavior` is safe. `process::mark_not_dumpable` returns its outcome; nothing in the crate calls it, so the program decides (PR 7).
  9. There is no pause between tries while the key service is down, and no single flight: requests that find a key due at once each call (SR-149, SR-157, accepted for the local file); PR 9 adds both.
  10. The key file rule is a copy of the server's (`attenuo-server/src/tls.rs`), as the crate cannot depend on the server.

### PR 3. The schema (all DDL, one migration)

- **Scope.** After the multi-tenancy plan's schema PRs. On SQLite and Postgres: `encryption_keys` (with `commitment`, `state`, `claimed_by`, `claimed_epoch`), `encryption_state`, the forget marker table; row-level security and grants on Postgres, the delete of key rows only through a `SECURITY DEFINER` shred function; `record_id` unique per chain; the v3 branch in `audit_chain_check` and in the `tenant_audit` trigger; the pending insert check reading the envelope; `audit_meta.entry_hash_sealed` in `audit_meta_guard`'s migration-only list; `blind_key` optional with `blind_key_wrapped` on both cursor tables and both guards changed to keep whichever is set immutable. Nothing writes the new forms yet.
- **Tests.** Migration of a large store rewrites no table (`pg_relation_filenode`, as the tenancy plan's PR 3b test does). The v3 branch against the vectors, on both triggers. A duplicate record id is refused in each chain. The runtime role cannot delete key rows except through the function, nor set `entry_hash_sealed`. A cursor's blind key, clear or wrapped, cannot change. Existing triggers' tests pass.
- **Mutations.** Drop the v3 branch from the `tenant_audit` trigger: its vector test fails. Leave `record_id` non-unique in `tenant_audit`: the duplicate test fails. Let the runtime role write `entry_hash_sealed`: the guard test fails.
- **Must not break.** Migration tests, `SchemaTooNew`, `attenuo store import` of a store at the previous version, the Postgres fault suite.
- **As built.** Migration 21 on both stores (`crates/attenuo-audit/src/postgres/migrations.rs` and `crates/attenuo-audit/src/sqlite/migrations.rs`); tests in `crates/attenuo-audit/tests/postgres/customer_keys.rs`, `tests/customer_keys.rs`, `tests/migrations.rs` and the row-level security tests. Nothing writes the new forms and `[encryption]` is still refused at start. Choices where the plan left a detail open:
  1. On Postgres the three tables are tenant tables, under the same `tenant_rows` and `platform_read` policies as the others, checked at open. The runtime role may read and insert them. It may update only `encryption_keys (state, claimed_by, claimed_epoch, retired_at)`, `encryption_state (values_sealed_at)` and `encryption_forget (generation)`, and may delete from none of them. A rewrap (a new `wrapped` and `kek_version`) needs a grant that the rotation work adds.
  2. `encryption_shred(tenant)` is `SECURITY DEFINER` with a fixed `search_path`; only the runtime role may run it (not `PUBLIC`), and open checks it with the other definer functions. It refuses the default tenant, the platform and a name that is not a tenant name, and runs only in a transaction whose `attenuo.tenant` is that tenant. It deletes the tenant's key rows, raises the tenant's forget marker by one (a new marker starts at 1) and returns the number of rows deleted.
  3. The forget marker table is `encryption_forget (tenant, generation)`: triggers refuse a delete, a rename, a truncate and a lower generation. In `encryption_state (tenant, values_sealed_at)`, `values_sealed_at` never changes once set, and rows are never deleted, renamed or truncated. SQLite has triggers that do the same, and they refuse a second insert for a tenant instead of replacing the row, so the code that writes these rows updates first and inserts only when no row is there.
  4. `encryption_keys` checks the form of every column: tenant, key id (1 to 64 of `A-Z a-z 0-9 - _`), purpose (`dek` or `index`), backend, KEK reference and version, wrapped bytes (1 to 8192), commitment (64 lowercase hex digits). A `spare` row names its node and epoch, and `retired_at` is set exactly when the state is `retired`. No trigger orders the states; the key ring does.
  5. Record ids: the expression indexes on `audit` and on `tenant_audit` (by tenant) are made again as unique indexes. On Postgres, a store that holds a record id twice in a chain fails the migration with the unique index's error and stays at schema 20; on SQLite the migration looks first and names the chain and the record id. The test helpers that forge a row by copying another now give the copy its own record id.
  6. The v3 branch: a row whose record is a JSON object with a `sealed` member is hashed as an envelope (`audit_entry_hash_sealed`, in SQL, tested against the vectors and against the Rust function); a `sealed` other than `attenuo-sealed-record-v1` is refused, in both chain triggers and in the pending insert check. A row without `sealed` is checked as before.
  7. `audit_meta.entry_hash_sealed` is `attenuo-audit-entry-v3` on both stores. On Postgres the guard lets only the owner insert it, and nobody change or delete it. Comparing it at open and takeover comes with the code that writes sealed entries (PR 5).
  8. Cursors: `blind_key` may be NULL, `blind_key_wrapped` (1 to 1024 bytes) is added, and a check keeps exactly one of them set; on Postgres the guards keep both unchanged. SQLite builds the two cursor tables again (they hold a few rows); Postgres rewrites no table, which the test checks with `pg_relation_filenode` over 20,000 rows.
  9. `attenuo store import` refuses a SQLite file with any row in the three tables or a cursor whose blind key is wrapped (code `encryption`), and needs `entry_hash_sealed` to be the value above.
  10. A node at schema 20 cannot share a store at schema 21 (`compatible_from` 21 on Postgres): it compares `audit_meta_guard` with its own copy and would refuse the store.

### PR 4. Key rows, the key ring and the DEK lifecycle

- **Scope.** `KeyRing` per tenant: makes a DEK at the first seal of a process life, commits its row, appends `dek_created` (with the commitment) in the same batch as the first entry sealed with it, rotates at half use or half age, keeps one spare per node and tenant (state `spare`, claimed by the node, held unwrapped), makes the index key per epoch with `index_key_created`. Reads unwrap through the cache and check each key against the commitment in the chain (cached once per DEK). Store trait methods with conformance cases. `[encryption]` parsed and refused at start. The key ring keeps unwrapped keys and the key objects built from them only with their `KeyHandle`, and uses them through `KeyCache::with_key` (or checks `KeyCache::is_current` before each use), dropping both when the handle is not current; a test withdraws a key while the ring holds it and shows the next use fails.
- **Tests.** No seal before its DEK's row commits (a failing-commit hook). A process that seals nothing makes no DEK. A crash loop of N restarts that each seal one entry adds at most N key records; one that seals nothing adds none; spares are made at most once per half age. A spare is used only by the node that made it; a restarted process cannot use its old spare. A swapped DEK row (another tenant's, or another key with this id) fails its commitment. Cross-tenant cases.
- **Mutations.** Load a `SealingDek` from a row: the invariant test fails (it does not compile without the mutation removing the type split, which is the point). Skip the commitment: the swap test fails. Write `dek_created` after the first sealed entry: the order test fails.
- **Must not break.** Conformance on all stores.

### PR 5. Sealed audit records and entry hash v3. Security review.

- **Scope.** The writer seals in the append path (SQLite) and when a pending record is written (Postgres). `AuditEntry` reads envelopes; `walk_entries` picks the construction; the rule "no clear entry after a sealed one" with the two fixed-schema exceptions, checked member by member. `entry_from_columns` for envelopes. The signer opens every sealed entry it is about to sign, checks the record against the header, recomputes the tags, checks the DEK's commitment and the record id's uniqueness, and latches on a failure; while a tenant's keys are unavailable it does not sign that chain's sealed entries. Filters through tags under each index key of the time range. `attenuo audit verify --open`. Both SDK verifiers learn v3 (keyless) from the vectors.
- **Tests.** A sealed log verifies without the key, with it, and after its key file is deleted. Today's tamper tests on sealed rows. An envelope appended by a raw SQL insert with a valid hash but a ciphertext that does not open, a copy of an earlier envelope (refused by the unique id), and an envelope under a swapped DEK row: the signer latches and signs nothing past them. A clear entry after a sealed one is a break unless it matches an exception's schema exactly (an extra member, a wrong reason, a subject on a header-only record are breaks). Pending records drain sealed and the delete guard holds. Filters return the same entries as on a clear log, across an index epoch boundary.
- **Mutations.** Standard 1, 2, 4, 7, 8. Let the signer sign without opening: the appended-garbage test fails. Accept any clear `admin` record: the exception-schema test fails.
- **Must not break.** The tamper bound; the single-writer latch; prune, anchors, export cursors; conformance on all stores; `scripts/backup-restore-smoke.sh`.

### PR 6. Sealed values in the lease store and console tables. Security review.

- **Scope.** The values of ADR-0040 section 1's second table sealed on write and opened on read through the scoped store handle; tags for `approvals.call_hash`, `lease_subjects.subject`, `console_sessions.subject` (PR 1's tag code, PR 4's key ring); clear values refused once `values_sealed_at` is set.
- **Tests.** Conformance with sealing on. No plaintext of known values in the files (SQLite scan, raw Postgres query). Values moved between cells or tenants fail. Identical-retry approvals, revoke by user, the lease tree and ending sessions by subject work. A rollback of a cell to an older ciphertext of the same cell opens: a test pins this documented limit.
- **Mutations.** Standard 1 per table, 2, 5. Look approvals up by the plain call hash: the retry test fails.
- **Must not break.** ADR-0027 and ADR-0033 holder binding, notice delivery, the Postgres fault suite.

### PR 7. Turn it on: the default tenant with a key file

- **Scope.** `[encryption]` with `backend = "file"` accepted. `attenuo store enable-encryption` (schema owner on Postgres): checks, first index key, `encryption.enable`, platform HMAC keys wrapped by the platform KEK, the format gate raised. Start rules: `[encryption]` absent with a sealed entry or key rows refuses; a key file in the database's directory refuses; unreachable KMS or a refused credential starts degraded (`/readyz` not ready). Outage behaviour: header-only denial and revocation records; `encryption_key_unavailable` (503) and `encryption_key_withdrawn` (410) in `ERROR_CODES` and the docs table; `"content"` markers in `GET /admin/audit`; metrics; `secure_delete = ON`. Docs: a guide "Encrypting stored data", A11 to A14 in the threat model, config, CLI and HTTP references, a `CHANGELOG` entry, and **a runbook for accidental KEK loss** (what the KMS backup must hold, the optional second KEK, what is unrecoverable without either). The server calls `attenuo_kms::process::mark_not_dumpable` once at start when `[encryption]` is set and refuses to start, or reports it, when that fails; every use of a cached key goes through a `KeyHandle`, through `with_key` or checked with `is_current`, with a test that a withdrawn key is not used by a request that started before the withdrawal.
- **Tests.** End to end on SQLite and Postgres. Key file removed: within `cache_seconds` (test clock) content reads answer 410, decisions are denied and each denial is in the chain as a header-only record; revocation works and is recorded. Start: `[encryption]` removed with a sealed store refuses; degraded start, then recovery when the key comes back, with `key_restored`. A synthetic old reader refuses the store.
- **Mutations.** Write a clear full record during an outage: the exception-schema check fails it. Start without `[encryption]` on a sealed store: the start test fails.
- **Must not break.** Every suite with `[encryption]` absent; `scripts/console-smoke.sh`; the reference config test.

### PR 8. Exports, archives, key bundles and imports

- **Scope.** `attenuo audit export` and prune archives write envelopes as stored (export format version 3 when sealed entries are present), byte-reproducible; `--open` writes records opened, with a warning. `attenuo encryption export-keys` writes a key bundle (wrapped key rows and commitments). `attenuo audit verify --open --keys <bundle>` opens an export without server config, with a KMS identity given to the auditor, checking commitments against the export's own key records. SIEM `content` per sink (`opened`, `sealed`, `both`). Imports copy key rows and check that the target's KEK unwraps each and matches its commitment.
- **Tests.** Automatic prune of a sealed log: an archive made twice is identical, and a retry after a failed prune does not fail `archive_exists`. An export plus bundle opens on a host with no server config. With the key file deleted, nothing opens. Import with another KEK is refused before writing.
- **Mutations.** Make a fresh nonce when exporting: the reproducibility test fails.
- **Must not break.** Export, archive and SIEM formats with encryption off, byte for byte; ADR-0036 cursor rules.

### PR 9. The Vault Transit backend. Security review.

- **Scope.** The Vault client moves into `attenuo-kms` unchanged. A pause between tries while the service is down, so an outage does not turn every use of a key into a call (pass 22, SR-149), and one call per key at a refresh however many requests find it due (single flight, SR-157). `VaultWrapper` with `encrypt`, `decrypt`, `rewrap` on an `aes256-gcm96` key; after a `403`, `auth/token/lookup-self` decides credential-class or key-class; `400` for a missing or deleted key is key-class; connect errors, `429`, `5xx` service-class. Start checks key type and not exportable. The fake Vault gets the routes, `lookup-self`, disable, delete, rotate, and token expiry. `scripts/live-vault-smoke.sh` gains the wrap steps; the ADR's facts from memory are checked against the Vault documentation.
- **Tests.** An expired shared token keeps every tenant's keys within the bound and does not withdraw any; a policy removed for one tenant's key withdraws that tenant only; restoring it resumes. Rotation, rewrap, slowness, redirects, wrong key type, a Vault answering another key's ciphertext (commitment fails). The signer's tests unchanged after the move.
- **Mutations.** Map every `403` to key-class: the expired-token test fails.
- **Must not break.** `tests/vault_signer.rs`; ADR-0035's bounds.

### PR 10. Rotation

- **Scope.** `rewrap-keys` (CLI and `POST /admin/encryption/rewrap`, step-up), batched and resumable, with `encryption.rewrap`. The rewrap command calls `KeyCache::adopt` for each row it rewraps, so the node that runs it keeps serving those keys with their new rows, during an outage too; other nodes make one call per new row (ADR-0040 amendment item 8). Index key epochs exposed in metrics with DEK age and use.
- **Tests.** Old KEK version disabled after a rewrap: everything opens. Interrupted rewrap resumes. Filters across three index epochs.
- **Mutations.** Mark a row re-wrapped before storing its blob: the interruption test fails.
- **Must not break.** Reads during a rewrap.

### PR 11. One key per tenant. Security review.

- **Scope.** `[tenancy.encryption]` (platform only; a `tenant.toml` naming a key is refused). Per-tenant key rings and index keys through `TenantCtx`; the platform chain and console sessions on the top-level key. A tenant created with encryption on gets its own run-limit, span and window HMAC keys, made in process and wrapped by its KEK; an existing tenant keeps the platform keys (ADR-0040 section 7). Sinks of a tenant made after enabling store their blind key wrapped by the tenant's KEK. `enable-encryption --tenant`. `tenant` label on metrics when tenancy is on.
- **Tests.** Two tenants with the same names on two KEKs: different tags; values moved between them fail; one withdrawn leaves the other working; each chain verifies without keys. A new encrypted tenant's window digests are not those of the platform key. Cross-tenant conformance with sealing on.
- **Mutations.** Standard 5. Share an index key: the tag test fails. Give a new tenant the platform window key: the digest test fails.
- **Must not break.** The tenancy plan's cross-tenant suite; the default tenant.

### PR 12. Shredding. Security review.

- **Scope.** `forget` (on this node now, other nodes through the marker at their next check); `tenant shred` (CLI offline and platform route with step-up and typed confirmation): forget, delete key rows through the PR 3 function, disable, `encryption.forget` and a platform record. 410 on every content route. The shred runbook in the guide.
- **Tests.** After a shred no content opens through any route or command with the KEK still present; the chain verifies keyless; other tenants unaffected; a second node forgets within the bound. A backup from before the shred opens while the KEK lives and not after the fake deletes it.
- **Mutations.** Forget locally only: the two-node test fails. Delete every tenant's rows: the isolation test fails.
- **Must not break.** ADR-0039 disable semantics; the platform chain.

### PR 13. Lease-store history and backups

- **Scope.** `attenuo store seal-existing [--tenant]` (online, batched, resumable, its own DEK) and `values_sealed_at`. `attenuo audit backup` uses `VACUUM INTO` when encryption is on. Wrapped blind keys for sinks made after enabling, for the default tenant. No sealing of audit history (dropped in review: ADR-0040 section 7).
- **Tests.** After `seal-existing`, no known plaintext in live rows; with `secure_delete` none in the main file (the WAL caveat documented). A backup made with `VACUUM INTO` restores and verifies, and holds no free page with known plaintext deleted before it.
- **Mutations.** Set `values_sealed_at` before the last batch: the resume test fails.
- **Must not break.** `scripts/backup-restore-smoke.sh`; restores of backups made by the page-copy path.

### PR 14. Measurements

- **Scope.** A dated bench note under `docs/design/bench/`: appends with and without sealing (SQLite and Postgres, 1 and 32 clients), the signer's opening cost, row and file size, `GET /admin/audit` with opening, **long reads over many DEKs** (a year of history at one DEK per process per day, cold cache: unwraps, time, `max_unwraps_per_request`), start-up with 1, 50 and 500 tenants, KMS calls per minute at steady state, rewrap per 1,000 rows. Repeated after PR 9 and PR 11.
- **Must not break.** Older bench notes are not edited.

### PR 15 (later). Cloud KMS wrappers

- **Scope.** `aws-kms` and `gcp-kms` on the clients ADR-0041 adds to `attenuo-kms`, binding the wrap context as encryption context or additional authenticated data, with the same three error classes. Not started before ADR-0041 is accepted.
- **Tests.** Against fakes in the test tree; a live smoke script outside CI.
