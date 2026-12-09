# Security review, pass 22

- Date: 2026-12-09
- Branch: `feat/byok-kms-wrapper` (base: `90cd84b9` on main, for the review and the fixes)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [customer-held keys plan](../design/byok-plan.md) (PR 2), [pass 21](security-review-2026-12-09-pass21.md), [ADR-0030](../decisions/0030-upstream-credentials.md) (key file rules), [ADR-0004](../decisions/0004-rust-workspace-layout.md) (crate layout)

## Scope and method

The second step of customer-held encryption keys: the new crate `crates/attenuo-kms` (the `KeyWrapper` interface, `WrapError` and its three classes, the `file` backend, the per-tenant `KeyCache` and its `KeyHandle`, the clocks it measures on, and marking the process not dumpable) and its tests. Nothing in attenuo uses the crate yet and `[encryption]` is still refused at start, so no route, record or stored byte changes; the question is whether the cache keeps and drops keys as ADR-0040 section 3 says, and whether the key file is read as safely as the other secret files.

The code was read against ADR-0040 sections 3, 4 and 5 and the file rules of ADR-0030. The attackers are A11 (writes the database, here the wrapped key rows), A13 (the running service, out of scope) and an operator's mistakes (a key file open to others, a key file replaced or removed). Time is moved by a test clock that has a boot clock, an `Instant` clock and a wall clock, so a suspend, a wall clock set forward or back, and the end of each bound are tested without sleeping.

The review was done in two readings. The first found SR-146 to SR-150 and checked seventeen guards by mutation. The second, a reading of the cryptography and the cache against the ADR's bounds, found SR-151 to SR-161 and more guards that no test pinned: removing any of them left every test green. Each of those now has a named test, and the whole table below (forty mutations) was run again on the final code: each was applied by hand, the named test run and seen to fail, and the change reverted. Guards not in the table were not checked by mutation. Sixteen findings, numbered from SR-146. Twelve are fixed on this branch; four are accepted with their reasons.

## Summary

| Severity | Found | Fixed (here) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 |
| Low | 4 | 4 (SR-146, SR-151 to SR-153) | 0 | 0 |
| Info | 12 | 8 (SR-147, SR-154 to SR-156, SR-158 to SR-161) | 0 | 4 (SR-148 to SR-150, SR-157) |
| **Total** | **16** | **12** | **0** | **4** |

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-146 | Low | `KeyCache::unwrap` | A call that started before a tenant's keys were dropped could put its key back | Fixed: a generation per tenant; a call from before the drop returns its key but does not cache it |
| SR-147 | Info | `FileWrapper` | The ADR did not say which key the file backend wraps under; the KEK bytes used directly would be an AES key that a later use could share | Fixed: the AES-256-GCM key is HKDF of the KEK with its own label |
| SR-148 | Info | `WrapErrorKind::UnwrapRefused` | A wrapped key that does not unwrap is key-class, so one changed key row drops the whole tenant's cache | Accepted |
| SR-149 | Info | `KeyCache::unwrap` | During an outage every use of a key past `cache_seconds` calls the key service again | Accepted for the `file` backend; a pause between tries is in plan PR 9 |
| SR-150 | Info | `FileWrapper`, `KeyCache` | Copies of keys outside attenuo's own heap buffers are not zeroed | Accepted, as ADR-0040 section 3 says |
| SR-151 | Low | `FileWrapper`, `KeyCache` | A removed key file could leave keys usable for almost twice `cache_seconds` | Fixed: the file is read at every call |
| SR-152 | Low | `KeyCache` | A caller that kept an unwrapped key kept it past a withdrawal | Fixed: `KeyHandle` and `KeyCache::is_current`; the rule is stated and is in plan PR 4 and PR 7 |
| SR-153 | Low | `KeyCache` | The size bound was global, so one tenant's reads could push out another's keys | Fixed: `max_cached_keys` is per tenant |
| SR-154 | Info | `KeyCache` | A hit ignored the wrapped key it was asked for | Fixed: a hit must match a digest of the wrapped key |
| SR-155 | Info | `FileWrapper` | File reads and AES ran under a lock, and the deadline was checked only on entry | Fixed: no lock; the deadline is checked after the read too |
| SR-156 | Info | `KeyCache::unwrap` | A success that started before a withdrawal cleared the tenant's failing state | Fixed |
| SR-157 | Info | `KeyCache::unwrap` | No single flight: requests that find a key due at once each call the key service | Accepted; ADR-0040 corrected; single flight is in plan PR 9 |
| SR-158 | Info | `KeyCache::new`, `FileWrapper::open` | Building a cache or a wrapper marked the whole process not dumpable | Fixed: the program calls `process::mark_not_dumpable` itself |
| SR-159 | Info | docs, non-Unix | The text said only the server's account could read the key file, but root-owned group-readable files pass; on non-Unix no owner or mode was checked | Fixed: the text states the rule; the backend is refused without Unix owners and modes |
| SR-160 | Info | `WrapContext::associated_data` | The backend and the KEK version were not bound to a wrapped key | Fixed: both are in the associated data |
| SR-161 | Info | `FileWrapper` | Error kinds and texts: a path through a non-directory or a link loop was `unavailable`; the "another key" error advised a restart step that does not exist | Fixed |

## Findings

### SR-146: a racing call could put a withdrawn key back (Low, fixed)

- **What it is.** The cache calls the backend without its lock held, so a slow key service holds up only the calls that need it. Without a guard, a call that started before a key-class error of another call (or a `forget_tenant`) and succeeded after it would insert its key into the cache again.
- **Effect.** After a withdrawal, a key of the tenant would stay usable from the cache for another `cache_seconds`, longer than ADR-0040 allows. Low: it needs a call in flight at the moment of the drop.
- **Fix.** Each tenant has a generation, set to a value never used before whenever its keys are dropped. A call reads it before calling the backend and caches its key only if it has not changed. The caller still gets the key it was given, in a handle that is not current.
- **Test.** `a_call_that_started_before_a_withdrawal_does_not_put_its_key_back`.

### SR-147: the file backend's wrapping key (Info, fixed)

- **What it is.** ADR-0040 says the `file` backend wraps "with AES-256-GCM in process" and does not say under which key. The plain reading uses the KEK bytes as the AES key.
- **Effect.** None today. But the plan wraps more under the same KEK later, and pass 21 set the rule that no key is used for two purposes (SR-139).
- **Fix.** The AES-256-GCM key is HKDF-SHA256 of the KEK (salt empty, info `attenuo-kek-file-wrap-v1`).
- **Test.** `the_wrap_is_aes_gcm_under_hkdf_of_the_kek` opens a wrapped key with its own HKDF and AES-GCM from the KEK's bytes and the written associated data, and shows that the KEK itself, another label and the associated data without the backend and version do not open it.
- **The bound on wraps.** Every node that uses the file wraps under the same derived key for the KEK's whole life, with random 96-bit nonces. n wraps repeat a nonce with a chance of about n^2 / 2^97. A KEK wraps one key per DEK and per index key, a few per tenant per process start and per day; a million wraps give about 2^-57, far within NIST's limit of 2^32 encryptions per key. The ADR's amendment and the backend's documentation say so.

### SR-148: one changed key row drops a tenant's cache (Info, accepted)

A wrapped key that does not unwrap under the KEK and its context is `unwrap_refused`, which is key-class, so the cache drops every key of that tenant. For a single key row changed in the database (A11) that is more than needed: the tenant's other keys are unwrapped again at their next use, one call each, and if the key service is down at that moment the tenant is without keys early. Accepted: whoever can change key rows can already deny service by deleting them, the cost is calls and not data, and the stricter reading fails closed.

### SR-149: calls during an outage (Info, accepted)

Past `cache_seconds`, each use of a key calls the backend; while the key service is down, every one of those calls fails and the cached key is used. There is no pause between tries. For the `file` backend a call is a local file read, so this is accepted here; plan PR 9 adds a pause for the Vault backend.

### SR-150: copies of keys that are not zeroed (Info, accepted)

The heap buffers the crate keeps keys in are zeroed when dropped: the file backend's KEK, and each cached key once its last holder drops it. Other copies are not: the `Zeroizing` array an unwrap returns by value may leave copies where it was moved from; `ring`'s key objects (the file backend's wrapping key, held for the life of the wrapper) and its HKDF intermediate key are not zeroed; and the base64 decoding of the key file does not run in constant time. The `file` backend holds its key for the life of the process anyway (ADR-0040 section 5). The crate documentation states this list instead of a general promise.

### SR-151: a removed key file kept keys usable for almost twice `cache_seconds` (Low, fixed)

- **What it was.** The file backend read its file again only when the last read was `cache_seconds` old and answered from memory in between, while the cache took every answer as a fresh good call. A file removed at t=1, and a first unwrap of another key at t=299, gave that key a good call at t=299, served until t=599.
- **Fix.** The file is read and compared with the KEK at every wrap, unwrap and rewrap; the cache keeps those calls to about one per key per `cache_seconds`. The `reread_every` setting and the clock argument are gone from `FileWrapper::open`.
- **Tests.** `the_file_is_read_at_every_call`; `a_removed_key_file_ends_every_key_within_cache_seconds` (three keys of one tenant and one of another, unwrapped at different times, the file removed in between, each second checked: nothing unwrapped after the removal is served, and nothing at all at removal plus `cache_seconds`).

### SR-152: a kept key outlived its withdrawal (Low, fixed)

- **What it was.** A withdrawal dropped the cache's own reference; a caller holding the key, or a key object built from it, kept it as long as it liked.
- **Fix.** `unwrap` returns a `KeyHandle` with its tenant's generation, which changes on every withdrawal, forget and bound expiry; `KeyCache::is_current` says whether a handle may still be used. The type documentation, the crate documentation and ADR-0040's amendment say the bounds hold only if a caller that keeps a key, or anything derived from it, across requests checks this before each use. Plan PR 4 (the key ring) and PR 7 (the server) carry the check and a test.
- **Tests.** `a_key_class_error_drops_only_that_tenant` (a held handle stops being current; the other tenant's stays current), `service_errors_keep_keys_until_the_bound`, `a_sweep_drops_keys_past_the_bound_without_a_call`.

### SR-153: one tenant could push out another's keys (Low, fixed)

- **What it was.** `max_cached_keys` bounded the whole cache, so a tenant reading many old DEKs pushed out other tenants' active keys; during an outage those tenants were then without keys before their bound.
- **Fix.** The bound is per tenant, and only the inserting tenant's least recently used key is dropped.
- **Test.** `the_size_bound_is_per_tenant`, which ends with the other tenant served during an outage after many reads by the first.

### SR-154: a hit ignored the wrapped key (Info, fixed)

A hit matched tenant, id and purpose only, so a key row replaced under the same id (a bug, a restore, A11) was answered with the old key. An entry now keeps SHA-256 of the backend, KEK reference, KEK version and wrapped bytes; another wrapped key is a miss, and during an outage the cached key is served only for the wrapped key it came from. Test `another_wrapped_key_under_the_same_id_is_a_miss`.

### SR-155: work under the lock, deadline on entry only (Info, fixed)

The file backend read its file and ran AES-GCM under a mutex, and checked the deadline only on entry. The wrapper now holds nothing that changes, so it takes no lock; it checks the deadline before and after reading the file.

### SR-156: a stale success cleared `failing` (Info, fixed)

A success that started before a withdrawal cleared the tenant's failing state, hiding the withdrawal from the metrics. It is cleared only when the generation has not changed. The race test reads it.

### SR-157: no single flight (Info, accepted)

Requests that find the same key due at one moment each call the key service. ADR-0040 section 3 said "one KMS call per `cache_seconds`"; it now says about one, and why. Single flight is in plan PR 9's scope, next to the pause between tries.

### SR-158: a process-wide side effect in constructors (Info, fixed)

`KeyCache::new` and `FileWrapper::open` marked the whole process not dumpable, so any test or program that built one changed how the process can be debugged, and a failure was only logged. `process::mark_not_dumpable` now returns its outcome and nothing in the crate calls it; plan PR 7 has the server call it once at start and refuse to start or report a failure. Its test is in a test binary of its own (`tests/not_dumpable.rs`), and `building_a_wrapper_or_a_cache_leaves_the_process_as_it_was` checks the constructors.

### SR-159: the key file rule as written (Info, fixed)

The crate documentation, its README, the CHANGELOG and ADR-0040 section 5 said only the server's account could read the key file, while the rule (ADR-0030's) also accepts a file owned by root and readable by its group. The text now states the rule exactly. On a system without Unix owners and modes no owner or mode was checked at all; the backend is now refused there with a message that says why.

### SR-160: backend and KEK version not bound (Info, fixed)

The associated data of a wrapped key was `["attenuo-dek-wrap-v1", tenant, key_id, purpose]`. It is now `["attenuo-dek-wrap-v1", backend, kek_version, tenant, key_id, purpose]`, the version as a JSON number, before any row is stored, so a wrapped key does not unwrap as another backend's or another version's.

### SR-161: error kinds and texts (Info, fixed)

A path through a regular file (`ENOTDIR`) or a link loop (`ELOOP`) was `unavailable`, which keeps keys; it is now `key_not_found`, as a missing file is. The "another key" error advised restarting with the new key once every wrapped key was under it, a step nothing supports; the advice is gone. The trait's rewrap documentation now says what the file backend does (unwrap and wrap again under the same key with a new nonce).

## Mutations

Each was applied by hand to the final code, the named test run and seen to fail, and the change reverted.

| Mutation | Test that fails |
|---|---|
| Keep a tenant's keys after a key-level refusal (standard 6) | `a_key_class_error_drops_only_that_tenant` |
| Treat `credential_refused` as key-class | `a_refused_shared_credential_keeps_every_tenants_keys` |
| Measure the bounds on `Instant` alone | `the_bound_holds_across_a_suspend` |
| `Instant` instead of the boot clock, wall clock check kept | `the_boot_clock_alone_ends_the_bound` |
| Leave out the wall clock check | `the_bound_holds_across_a_wall_clock_jump` |
| On Linux, read `CLOCK_MONOTONIC` instead of `CLOCK_BOOTTIME` | `on_linux_the_bounds_are_measured_on_boottime` |
| Leave the purpose, or the tenant, out of the associated data | `wrong_context_fails` |
| Leave the backend, or the KEK version, out of the associated data | `the_wrap_is_aes_gcm_under_hkdf_of_the_kek` |
| Use the KEK directly as the AES key, or change the HKDF label | `the_wrap_is_aes_gcm_under_hkdf_of_the_kek` |
| Remove the wrapped length check | `wrong_context_fails` (0- and 11-byte blobs) |
| Do not read the key file at each call; accept a file with another key | `the_file_is_read_at_every_call` |
| Remove the regular-file check, the size check, the owner rule, the bit-for-others rule; allow group execute; refuse only setuid (not setgid or sticky); accept 32 zero bytes; quote the file's text in the error | `bad_key_files_are_refused_without_key_bytes` |
| Map `ELOOP` to `unavailable` | `a_path_that_cannot_lead_to_the_file_is_key_not_found` |
| Drop the key on a service-class error | `service_errors_keep_keys_until_the_bound` |
| No size bound | `the_size_bound_is_per_tenant` |
| Let a call from before a drop cache its key; let it clear `failing` | `a_call_that_started_before_a_withdrawal_does_not_put_its_key_back` |
| Serve a hit up to `max_unavailable_seconds` without a call | `a_refresh_makes_one_call` |
| A hit ignores the wrapped key | `another_wrapped_key_under_the_same_id_is_a_miss` |
| Leave the purpose out of the cache entry | `a_hit_must_match_the_purpose` |
| No sweep before a use | `a_use_drops_the_tenants_keys_past_the_bound` |
| No sweep after a failed call | `a_call_that_outlives_the_bound_does_not_serve_the_key` |
| Count a key's time from the end of its good call | `the_time_starts_when_the_good_call_starts` |
| No recent-use mark for a key served during an outage | `a_key_used_during_an_outage_counts_as_recently_used` |
| `is_current` ignores the generation | `a_key_class_error_drops_only_that_tenant` |
| `Debug` of an unwrapped key prints its bytes | `keys_never_print_their_bytes` |
| A constructor marks the process not dumpable | `building_a_wrapper_or_a_cache_leaves_the_process_as_it_was` |
| `mark_not_dumpable` does nothing | `marking_the_process_not_dumpable` |
| Key ids limited to 63 characters | `the_context_is_checked_and_bound` |

## Tried and held

- **The three classes.** Service (`unavailable`, `timeout`, `bad_response`) and credential (`credential_refused`) errors keep cached keys until `max_unavailable_seconds` after the last good call; key errors (`key_denied`, `key_not_found`, `key_disabled`, `unwrap_refused`) drop every key of that tenant and no other tenant's. A shared credential refused for two tenants leaves both with their keys.
- **The clocks.** A bound is the larger of the boot clock's time and the distance the wall clock moved, either way. A suspend, a suspend followed by the wall clock set back, and the wall clock alone moved forward or back by the bound each end it.
- **Recovery.** A good call after an outage or a withdrawal caches the key again and clears the tenant's failing state.
- **The key file.** Every refusal names the file and the rule and holds neither the key nor the file's text. `Debug` of every type that holds a key (`UnwrappedKey`, `KeyHandle`, `KeyCache`, `FileWrapper`, the fake key service) and of `Wrapped` holds no run of the key's bytes: four bytes in hex of either case, three as a decimal list, or eight characters of its base64 at any alignment.
- **One size check.** The key file is read in one bounded read and refused past 1024 bytes. A size check on the file's metadata before it was removed: the bounded read is the guard, and no test could tell the two apart.
- **Not dumpable.** `rustix` sets `PR_SET_DUMPABLE` to 0 with no `unsafe` in this crate; the test reads the flag back.

## Not covered

- **Nothing uses the crate yet.** The key ring, the start-up checks (including the refusal of a key file in the database's directory and the call of `mark_not_dumpable`), the metrics and the outage records come with later steps of the plan and get their own passes.
- **The mode rule is written twice.** `attenuo-kms` has its own copy of the key file rule of `attenuo-server/src/tls.rs`, since the crate cannot depend on the server.
- **Running as root.** The test host ran as root, so "group may read, owned by the server's account" ran only in the unit test of the rule; the other-owner case ran with a file given to another uid.
- **The deadline after the file read** is checked but has no test: a file read cannot be made slow in a test without a hook in the reader.
- **Side effects of not dumpable.** With the mark set, `/proc/<pid>` entries belong to root and a debugger of the same account cannot attach; checked again when the server first sets it (plan PR 7).
- **Memory beyond attenuo's buffers**: swap, hibernation images and memory snapshots of a virtual machine (ADR-0040 section 3).
