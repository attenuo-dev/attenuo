# Security review, pass 21

- Date: 2026-12-09
- Branch: `feat/byok-sealing-primitives` (base: `51e5adde` on main, for the review and the fixes)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [customer-held keys plan](../design/byok-plan.md) (PR 1), [pass 20](security-review-2026-11-16-pass20.md), [threat model](../spec/threat-model.md)

## Scope and method

The first step of customer-held encryption keys, and nothing else: `crates/attenuo-audit/src/seal.rs` (the sealed record and value envelopes, the keys, the commitments, the keyed tags, the sealed entry hash), its tests, the published vectors in `crates/attenuo-audit/tests/vectors/sealed-v1.json` and the checker `scripts/check-seal-vectors.py`. Nothing in attenuo calls the module yet, so no stored byte, route or command changes; the question is whether the formats are right before they are published and stored.

The cryptography was read against ADR-0040 sections 2, 3, 5 and 6: which key each HMAC, HKDF and AES-GCM call uses, what each associated data and committed message holds, and what a reader with the database but no key can and cannot change. The attackers are A11 (writes the database) and A12 (reads a backup) of the ADR. Each point below got a test, and every guard was checked by removing it and seeing a named test fail (the plan's mutation rule). The primitives were checked against RFC 5869, RFC 4231 and the GCM specification's vectors, and the whole vector file against a second implementation in Python with the `cryptography` package, which CI now runs. Seven findings, numbered from SR-139. Six are fixed on this branch; SR-145 is accepted and written into the ADR.

## Summary

| Severity | Found | Fixed (here) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 |
| Low | 2 | 2 (SR-139, SR-140) | 0 | 0 |
| Info | 5 | 4 (SR-141 to SR-144) | 0 | 1 (SR-145) |
| **Total** | **7** | **6** | **0** | **1** |

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-139 | Low | `seal::IndexKey` | Tags were made under the index key bytes, bound to neither the tenant nor the index key id | Fixed: a tag key from HKDF with `["attenuo-index-tag-v1", tenant, ix]`; ADR-0040 amended |
| SR-140 | Low | `seal::SealingDek::generate`, `IndexKey::generate` | The key bytes came back as a `Zeroizing<[u8; 32]>`, whose `Debug` prints them | Fixed: an opaque `KeyMaterial` |
| SR-141 | Info | `seal::RecordEnvelope::parse`, `seal::Cell` | An envelope naming `tenant: "default"` parsed, and integer row keys had no range | Fixed: both refused |
| SR-142 | Info | vectors and checker | The second implementation did not run in CI, and the vectors held no envelopes that must fail | Fixed: CI job `seal-vectors`; `must_not_parse` and `must_not_open` entries |
| SR-143 | Info | tests | No test showed that `ix` is in the associated data itself | Fixed: `the_index_key_id_is_in_the_associated_data` |
| SR-144 | Info | `seal` | Commitments were passed as text, and opened plaintext was not zeroed on the refusal paths | Fixed: a `Commitment` type; `Zeroizing` buffers |
| SR-145 | Info | ADR-0040 section 1 | The lengths of `leases` and `agents` show the chain depth, which is sealed | Accepted: written in the ADR as a known limit |

## Findings

### SR-139: tags not bound to their tenant and epoch (Low, fixed)

- **What it was.** A tag was HMAC-SHA256 with the index key bytes as the key, over `["attenuo-tag-v1", field, value]`. The commitment key came from the same bytes through HKDF. Neither the tenant nor `ix` entered the tag.
- **Effect.** If the same bytes ever served two tenants or two epochs (a key ring bug, a restored row, an operator copying a key), equal values got equal tags across them, so a reader of the database could join entries of two tenants, or across an epoch boundary that rotation is meant to cut. Low: it needs reused bytes, which the design never does on purpose, but the format is permanent once stored.
- **Fix.** The index key is now used only as HKDF input, as a DEK is: a tag key with info `["attenuo-index-tag-v1", tenant, ix]` and a commitment key with `["attenuo-index-commit-v1", tenant, ix]`. ADR-0040 sections 3 and 6 and its amendment of 2026-12-09 say so, and the vectors carry `okm_tag`.
- **Tests.** `the_same_index_bytes_under_another_tenant_or_id_give_other_tags`. Three mutations (the tag key back to the raw bytes, the tenant dropped from its info, `ix` dropped) each fail it and both vector tests.

### SR-140: key bytes printable through `Debug` (Low, fixed)

- **What it was.** `generate` returned `(key, Zeroizing<[u8; 32]>)`. `Zeroizing` passes `Debug`, `Clone` and `PartialEq` through, so `{:?}` of the returned pair, in a log line or a panic message, printed the DEK.
- **Fix.** `KeyMaterial`: the bytes on the heap inside a `Zeroizing` buffer, `Debug` printing `[redacted]`, no `Clone`, comparison, `Display` or serialization, and one reader, `expose()`, for wrapping under the KEK. `OpenOnlyDek::new`, `IndexKey::new` and the test constructors take it.
- **Tests.** `keys_never_print_their_bytes` now prints the whole tuple `generate` returns, and `KeyMaterial` alone, with `{:?}` and `{:#?}`, and looks for the bytes in hex, base64 and as a byte list. Making `Debug` print the bytes fails it.

### SR-141: inputs a second reader would judge differently (Info, fixed)

- **`tenant: "default"`.** A default-chain record carries no `tenant` member. Opening refused an envelope naming `default`, but parsing, which a verifier without the key does, accepted it. The two now agree: parsing refuses a `tenant` that is `default` or not a tenant name. Test `a_stored_tenant_member_never_names_default`; three mutations of the rule fail it.
- **Large integers.** A row key part above 2^53 has no exact double, and canonical JSON encoders differ on how to write it, so another implementation could compute other associated data. `Cell` now refuses integers outside plus or minus 2^53. Test `integer_row_keys_stay_within_two_to_the_53`; removing the bound, or moving it by one, fails it.

### SR-142: the vectors were checked only by code that shares the module's libraries (Info, fixed)

- **What it was.** The Rust test that writes the vectors computes each value twice, but both sides use `ring` and the same canonical JSON code, and an environment variable rewrites the file. The Python checker, which shares nothing, ran only by hand. The file had no inputs that must fail, so another implementation could accept what attenuo refuses.
- **Fix.** CI job `seal-vectors` installs `cryptography` from `scripts/seal-vectors-requirements.txt` (pinned with hashes, wheels only) and runs the checker when the sealing code, the vectors or the checker change, and on every push to main; `ci-ok` needs it. The file now holds 39 `must_not_parse` texts and 58 `must_not_open` envelopes, each with the error expected, and value vectors with integer row keys at exactly plus and minus 2^53, which open. The `must_not_open` entries include ciphertexts made with the right keys around a lying header (one per clear member) or a plaintext that is not a record (not UTF-8, not JSON, not an object, a member missing, an unknown member, not canonical, a repeated member, an escaped lone surrogate). The Rust test and the checker both read them; the checker has its own strict parser, finds repeated members with `object_pairs_hook`, checks the number of entries and of checks (an empty or cut file fails), and counts any crash as a failure. The test refuses to write the file when `CI` is set.
- **Checked.** The checker fails on an empty file, a file with one entry removed, a `must_not_parse` text replaced by a valid envelope, and a changed error name. Mutations of the checker itself (strict base64, the `default` rule, the integer range, the canonical check, the header comparison, the tag key, uppercase tags, the commitment) each make it fail, and so do sixteen more: the integer bound moved by one, each part of the plaintext check removed, the clear members read from the header instead of the record, each part of the tenant rule (reserved prefix, length, first character), the key id length, the table and the column name checks, the commitment's hex check and its case, the type of `agents` and `leases` elements, and the lone surrogate rule.
- **Agreement.** The checker now reads JSON as serde_json does on an escaped lone surrogate (refused, `Malformed`), and refuses an opened plaintext that is not UTF-8, not JSON or not a record's members (`BadPlaintext`) where it used to crash or accept. Each case has a vector. It checks a record's top-level members and their JSON types, not the inner structure of nested objects, the spelling of `at`, or the names allowed for `kind` and `decision`. A plaintext that Rust refuses on one of those can still pass the checker; only a writer holding the DEK can make one.

### SR-143: `ix` in the associated data was tested only through the vectors (Info, fixed)

- **Test.** `the_index_key_id_is_in_the_associated_data`: a record sealed with index key `ix-1`, relabelled `ix-2` and opened with the same bytes as `ix-2`, fails in AES-GCM (`OpenFailed`). With `ix` left out of the associated data the same case fails later, at the tag check, so the test fails on the error it gets. The vectors hold the same case.

### SR-144: typed commitments and zeroed plaintext (Info, fixed)

- `OpenOnlyDek::new` and `IndexKey::new` take a `Commitment`, parsed once from exactly 64 lowercase hex characters, instead of a string checked inside each constructor.
- The buffer AES-GCM opens into is a `Zeroizing<Vec<u8>>`, so a record that opens and is then refused (`BadPlaintext`, `HeaderMismatch`) is zeroed when it drops. `open_value` returns its plaintext in the same type. The canonical JSON a record is sealed from and the re-encoding that opening compares with are `Zeroizing` too, and the header's `id` and `at` are read from those bytes instead of from a `serde_json::Value` of the whole record.
- What stays unzeroed is stated in the module documentation and the plan: the `DecisionRecord` returned by `open_record` and the one passed to `seal_record`, the canonical JSON encoder's intermediate tree and the buffers it outgrows, and the JSON parser's scratch space.

### SR-145: the chain depth is visible (Info, accepted)

`chain_depth` is sealed, but `leases` is clear (ADR-0040 section 1) and `agents` holds one tag per agent, so both lengths give the depth of each entry. Hiding the number of agent tags alone would hide nothing while the lease ids stay clear, and they stay clear because enforcement and the run view read them. The ADR's amendment states it as a known limit.

## Tried and held

- **Key separation.** No key is used for two purposes: the DEK and the index key are only HKDF input; the AEAD key, the DEK commitment key, the tag key and the index commitment key come from distinct labels that name the tenant and the key id. The vectors show the same bytes under another id or tenant give another AEAD key and commitment (`dek-acme-2`, `dek-beta`).
- **Every header member is bound.** For each of the fifteen members, a changed value does not open: `OpenFailed`, or the earlier, more specific refusal for `dek`, `ix`, `tenant` and `sealed`. A ciphertext made by the module under a header that disagrees with its record is refused (`HeaderMismatch`) for each member (unit test `every_header_member_is_checked_against_the_record`).
- **Commitments.** A key is checked against its commitment, in constant time, before it can open anything; another key's bytes, another id, another tenant and another key's commitment all fail.
- **Nonces and the use count.** 64 seals of the same value give 64 nonces and ciphertexts; a seal at the limit of 2^28 is refused and not counted; a key read back from storage has no way to seal (a doctest that must not compile).
- **Parsing.** Exactly the members, the canonical bytes, strict base64url (no padding, no unused bits, no standard alphabet), 12-byte nonces, ciphertexts of at least 16 bytes. Any one-byte change to a stored envelope fails (a property test).
- **Published vectors.** RFC 5869 case 3 (HKDF with the empty salt used here), RFC 4231 cases 1 and 2, the GCM specification's AES-256 cases 13, 14 and 16.

## Not covered

- **Nothing stores sealed data yet.** The key ring, the KMS, the store paths, the triggers and the signer's opening are later steps of the plan and get their own passes.
- **Memory.** Zeroing is of attenuo's own buffers. `ring`'s key objects keep the expanded keys until freed, and copies made by the allocator, swap or a core dump are outside what the code can reach (ADR-0040 section 3).
- **Side channels** were not measured: the constant-time comparisons rely on `ring` and `subtle`, and AES-GCM on `ring`'s implementation.
- **Header compare timing.** The rebuilt header is compared in constant time, but parsing and the earlier checks are not, and need not be: they work on values a reader of the database already has.
- **A redundant guard.** The parser's "encodes back to the same text" check for base64url survives its own removal, because the `base64` crate's decoder already refuses padding and unused bits; the tests pin that behaviour, and the check stays in case the engine's settings change.
