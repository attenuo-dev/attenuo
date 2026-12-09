# Security review, pass 22

- Date: 2026-12-09
- Branch: `feat/byok-kms-wrapper` (base: `90cd84b9` on main, for the review and the fixes)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [customer-held keys plan](../design/byok-plan.md) (PR 2), [pass 21](security-review-2026-12-09-pass21.md), [ADR-0030](../decisions/0030-upstream-credentials.md) (key file rules), [ADR-0004](../decisions/0004-rust-workspace-layout.md) (crate layout)

## Scope and method

The second step of customer-held encryption keys: the new crate `crates/attenuo-kms` (the `KeyWrapper` interface, `WrapError` and its three classes, the `file` backend, the per-tenant `KeyCache` and its `KeyHandle`, the clocks it measures on, and marking the process not dumpable) and its tests. Nothing in attenuo uses the crate yet and `[encryption]` is still refused at start, so no route, record or stored byte changes; the question is whether the cache keeps and drops keys as ADR-0040 section 3 says, and whether the key file is read as safely as the other secret files.

The code was read against ADR-0040 sections 3, 4 and 5 and the file rules of ADR-0030. The attackers are A11 (writes the database, here the wrapped key rows), A13 (the running service, out of scope) and an operator's mistakes (a key file open to others, a key file replaced or removed). Time is moved by a test clock that has a boot clock, an `Instant` clock and a wall clock, so a suspend, a wall clock set forward or back, and the end of each bound are tested without sleeping.

The review was done in three readings. The first found SR-146 to SR-150 and checked seventeen guards by mutation. The second, a reading of the cryptography and the cache against the ADR's bounds, found SR-151 to SR-161 and more guards that no test pinned: removing any of them left every test green. The third, a reading of the cache's handles against rewraps, bound expiry and failures inside the backend, found SR-162 to SR-167. Each guard now has a named test, and the whole table below was run again on the final code: each change was applied, the crate's whole test suite run and the named test seen to fail, and the change reverted. Guards not in the table were not checked by mutation. Twenty-two findings, numbered from SR-146. Eighteen are fixed on this branch; four are accepted with their reasons.

## Summary

| Severity | Found | Fixed (here) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 |
| Low | 6 | 6 (SR-146, SR-151 to SR-153, SR-162, SR-163) | 0 | 0 |
| Info | 16 | 12 (SR-147, SR-154 to SR-156, SR-158 to SR-161, SR-164 to SR-167) | 0 | 4 (SR-148 to SR-150, SR-157) |
| **Total** | **22** | **18** | **0** | **4** |

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-146 | Low | `KeyCache::unwrap` | A call that started before a tenant's keys were dropped could put its key back | Fixed: a generation per tenant; a call from before the drop returns its key but does not cache it |
| SR-147 | Info | `FileWrapper` | The ADR did not say which key the file backend wraps under; the KEK bytes used directly would be an AES key that a later use could share | Fixed: the AES-256-GCM key is HKDF of the KEK with its own label |
| SR-148 | Info | `WrapErrorKind::UnwrapRefused` | A wrapped key that does not unwrap is key-class, so one changed key row drops the whole tenant's cache | Accepted |
| SR-149 | Info | `KeyCache::unwrap` | During an outage every use of a key past `cache_seconds` calls the key service again | Accepted for the `file` backend; a pause between tries is in plan PR 9 |
| SR-150 | Info | `FileWrapper`, `KeyCache` | Copies of keys outside attenuo's own heap buffers are not zeroed | Accepted, as ADR-0040 section 3 says |
| SR-151 | Low | `FileWrapper`, `KeyCache` | A removed key file could leave keys usable for almost twice `cache_seconds` | Fixed: the file is read at every call |
| SR-152 | Low | `KeyCache` | A caller that kept an unwrapped key kept it past a withdrawal | Fixed in the cache as mechanism and rule (`KeyHandle`, `KeyCache::with_key`, `KeyCache::is_current`), enforced by the consumers in later steps (plan PR 4 and PR 7) |
| SR-153 | Low | `KeyCache` | The size bound was global, so one tenant's reads could push out another's keys | Fixed: `max_cached_keys` is per tenant |
| SR-154 | Info | `KeyCache` | A hit ignored the wrapped key it was asked for | Fixed: a hit must match a digest of the wrapped key |
| SR-155 | Info | `FileWrapper` | File reads and AES ran under a lock, and the deadline was checked only on entry | Fixed: no lock; the deadline is checked after the read too |
| SR-156 | Info | `KeyCache::unwrap` | A success that started before a withdrawal cleared the tenant's failing state | Fixed |
| SR-157 | Info | `KeyCache::unwrap` | No single flight: requests that find a key due at once each call the key service | Accepted; ADR-0040 corrected; single flight is in plan PR 9 |
| SR-158 | Info | `KeyCache::new`, `FileWrapper::open` | Building a cache or a wrapper marked the whole process not dumpable | Fixed: the program calls `process::mark_not_dumpable` itself |
| SR-159 | Info | docs, non-Unix | The text said only the server's account could read the key file, but root-owned group-readable files pass; on non-Unix no owner or mode was checked | Fixed: the text states the rule; the backend is refused without Unix owners and modes |
| SR-160 | Info | `WrapContext::associated_data` | The backend and the KEK version were not bound to a wrapped key | Fixed: both are in the associated data |
| SR-161 | Info | `FileWrapper` | Error kinds and texts: a path through a non-directory or a link loop was `unavailable`; the "another key" error advised a restart step that does not exist | Fixed |
| SR-162 | Low | `KeyCache::unwrap` | After a rewrap every lookup missed, and during an outage the cached key was refused although it was inside its bound | Fixed: an entry knows up to four wrapped rows; a good call that gives the same key bytes adds its row; `KeyCache::adopt` for the rewrap command |
| SR-163 | Low | `KeyCache` | The bound expiry of any key of a tenant made every handle of that tenant stale and kept an in-flight refresh out of the cache | Fixed: a serial per entry; the tenant generation changes only on a withdrawal or a forget |
| SR-164 | Info | `KeyHandle` | A handle from another cache could read as current, and there was no guarded way to use a kept key | Fixed: a cache id in the handle; `KeyCache::with_key` |
| SR-165 | Info | `FileWrapper` | A key file rewritten in place could be read half written, giving `key_denied` and dropping the tenant's keys | Fixed: the file is read once more at once before a content or rule refusal; the docs say to replace it with a rename |
| SR-166 | Info | `KeyCache` | A tenant with a failing state and no keys was never forgotten, and a panic in the backend left its call counted as under way | Fixed: `forget_tenant` clears the failing state; a guard takes the call back on a panic |
| SR-167 | Info | docs, tests | The key file rule named the group as the server's; the `timeout` kind did not say a read that hangs in the OS is not interrupted; two tests failed when the process started not dumpable | Fixed |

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
- **Fix.** The cache gives the mechanism and states the rule; the consumers enforce it in later steps. `unwrap` returns a `KeyHandle`; `KeyCache::with_key` runs a closure on its key only while the handle is current, and `KeyCache::is_current` says whether it is (SR-163 says what current means). The type documentation, the crate documentation and ADR-0040's amendment say the bounds hold only if a caller that keeps a key, or anything derived from it, across requests uses it through `with_key` or checks `is_current` before each use; `KeyHandle::expose` is for immediate use in the same request. Plan PR 4 (the key ring) and PR 7 (the server) carry the rule and a test.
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

`KeyCache::new` and `FileWrapper::open` marked the whole process not dumpable, so any test or program that built one changed how the process can be debugged, and a failure was only logged. `process::mark_not_dumpable` now returns its outcome and nothing in the crate calls it; plan PR 7 has the server call it once at start and refuse to start or report a failure. Its test is in a test binary of its own (`tests/not_dumpable.rs`), and `building_a_wrapper_or_a_cache_leaves_the_process_as_it_was` (`tests/constructors.rs`) checks the constructors.

### SR-159: the key file rule as written (Info, fixed)

The crate documentation, its README, the CHANGELOG and ADR-0040 section 5 said only the server's account could read the key file, while the rule (ADR-0030's) also accepts a file owned by root and readable by its group. The text now states the rule exactly. On a system without Unix owners and modes no owner or mode was checked at all; the backend is now refused there with a message that says why.

### SR-160: backend and KEK version not bound (Info, fixed)

The associated data of a wrapped key was `["attenuo-dek-wrap-v1", tenant, key_id, purpose]`. It is now `["attenuo-dek-wrap-v1", backend, kek_version, tenant, key_id, purpose]`, the version as a JSON number, before any row is stored, so a wrapped key does not unwrap as another backend's or another version's.

### SR-161: error kinds and texts (Info, fixed)

A path through a regular file (`ENOTDIR`) or a link loop (`ELOOP`) was `unavailable`, which keeps keys; it is now `key_not_found`, as a missing file is. The "another key" error advised restarting with the new key once every wrapped key was under it, a step nothing supports; the advice is gone. The trait's rewrap documentation now says what the file backend does (unwrap and wrap again under the same key with a new nonce).

### SR-162: a rewrap made the cached key unknown (Low, fixed)

- **What it was.** A hit, and the use of a cached key during an outage, needed the entry's one wrapped-row digest to match. A rewrap gives every key row a new blob with the same key inside, so after it every lookup missed and made a call, and if the key service was down the cached key was refused although it was inside `max_unavailable_seconds`.
- **Fix.** An entry knows up to four rows (the oldest is forgotten first). On a miss by row alone, a good call whose key bytes are equal to the cached ones (compared in constant time) adds the new row to the entry instead of replacing it: the time starts again and the entry keeps its serial, so its handles stay current. `KeyCache::adopt(ctx, old, new, wrapper)` lets the rewrap command teach the cache the new row without a call (plan PR 10). A node that was not told finds the new row a miss and makes one call; during an outage it refuses the new row until the key service answers.
- **Tests.** `a_rewrapped_row_is_learned_by_its_first_good_call` (then an outage: both rows served), `adopt_teaches_the_cache_a_rewrapped_row` (rewrap, adopt, outage: served; a row not adopted is refused), `an_entry_remembers_a_few_rows_only`, `a_row_is_known_by_backend_key_reference_and_version`.

### SR-163: one key's expiry made every handle of its tenant stale (Low, fixed)

- **What it was.** Dropping any key at its bound moved the tenant to a new generation. A tenant with many old keys reaching their bound one by one made the handle of its active key stale again and again, and a refresh of the active key in flight at that moment returned a key that was not cached, so the next request called the service again.
- **Fix.** The tenant generation changes only on a withdrawal (key-class error) or a forget. Each entry has its own serial, from the same counter, given when the key enters the cache and kept while the same key is refreshed. A handle carries both; it is current while the generation is unchanged and the entry with its serial is still held and inside its bound. A key dropped at its bound, pushed out by the size bound or replaced by another key under the same id ends only its own handles.
- **Tests.** `old_keys_reaching_their_bound_leave_the_active_key_alone` (300 old keys reach their bound while a call for another key of the tenant is in flight: the active key's handle stays current and the call's key is cached), `a_handle_to_an_evicted_or_replaced_key_is_not_current`, `an_old_handle_stays_stale_after_a_forget_and_a_fresh_unwrap`, `a_forget_during_a_call_keeps_its_key_out`.

### SR-164: handles of another cache, and no guarded use (Info, fixed)

Generations and serials are counted per cache, so a handle given by one cache could match a key of another. Each cache has its own id, and a handle with another id is never current there (`a_handle_from_another_cache_is_never_current`). The id is unique within the process (a counter), not random: handles do not leave the process. `KeyCache::with_key(&handle, f)` runs `f` on the key only while the handle is current and returns `None` otherwise; it is the documented way to use a kept key (`with_key_runs_only_while_the_handle_is_current`). `f` runs with the cache's lock held, so it must be short and must not call the cache.

### SR-165: a key file read half written (Info, fixed)

A key file rewritten in place (not replaced by a rename) can be read short for a moment. That read is `key_denied`, which is key-class, so every tenant whose call saw it lost its cached keys. The backend now reads the file once more, at once and without a pause, before it refuses for the file's contents or a file rule. The crate README and the plan say to replace the key file with a rename. Test `a_key_file_seen_half_written_is_read_again` (a hook in the reader writes a short file before the first read and the whole file before the second; with a short file both times the refusal stands).

### SR-166: tenant state that was never forgotten (Info, fixed)

A tenant's state is forgotten when it holds no key, no failure and no call under way. A tenant with a failing state and no keys stayed until a call for it succeeded, and `forget_tenant` did not clear the failing state. A panic inside the backend's `unwrap` left the call counted as under way, so the tenant was never forgotten. `forget_tenant` now clears the failing state, and a guard takes the call back when the backend panics. Tests `forget_clears_the_failing_state`, `a_backend_panic_leaves_no_call_under_way`, `a_sweep_during_a_first_call_keeps_the_tenant`.

### SR-167: texts and tests (Info, fixed)

The key file rule called the reading group "the server's"; the rule checks only that a group-readable file is owned by root, so the text now says that. The `timeout` kind now says that a read that hangs in the OS is not interrupted: the deadline is checked before and after it. `building_a_wrapper_or_a_cache_leaves_the_process_as_it_was` and `marking_the_process_not_dumpable` failed when the process started not dumpable; they now skip with a printed reason. The first is in a test binary of its own (`tests/constructors.rs`), so another test that builds a cache first cannot make it skip.

## Mutations

Each was applied to the final code, the crate's whole test suite run and the named test seen to fail (other tests often fail too), and the change reverted. Two changes are not in the table because no test can tell them apart from the code: they are listed after it.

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
| `Debug` of an unwrapped key prints its bytes | `keys_never_print_their_bytes` |
| A constructor marks the process not dumpable | `building_a_wrapper_or_a_cache_leaves_the_process_as_it_was` (a test binary of its own) |
| `mark_not_dumpable` does nothing | `marking_the_process_not_dumpable` |
| Key ids limited to 63 characters | `the_context_is_checked_and_bound` |
| On Linux, read the boot clock with another id than the one named | `on_linux_the_bounds_are_measured_on_boottime` (it records the id the clock is read with) |
| A good call with a new row and the same key bytes does not add the row; or replaces the entry | `a_rewrapped_row_is_learned_by_its_first_good_call` |
| A refresh of a known key keeps its old start time | `a_refresh_makes_one_call` |
| A refresh counts from the end of its call | `the_time_starts_when_the_good_call_starts` |
| `adopt` does nothing; `adopt` accepts a row the entry does not know | `adopt_teaches_the_cache_a_rewrapped_row` |
| No bound on the rows an entry knows | `an_entry_remembers_a_few_rows_only` |
| The outage path serves a cached key for a row it does not know | `another_wrapped_key_under_the_same_id_is_a_miss` |
| Leave the backend, the KEK reference or the KEK version out of the row digest (each) | `a_row_is_known_by_backend_key_reference_and_version` |
| A key reaching its bound moves the tenant to a new generation | `old_keys_reaching_their_bound_leave_the_active_key_alone` |
| `is_current` ignores the serial; eviction removed | `a_handle_to_an_evicted_or_replaced_key_is_not_current` |
| `is_current` ignores the cache id | `a_handle_from_another_cache_is_never_current` |
| `with_key` runs whether or not the handle is current | `with_key_runs_only_while_the_handle_is_current` |
| `forget_tenant` without a new generation | `a_forget_during_a_call_keeps_its_key_out` |
| `forget_tenant` keeps the failing state | `forget_clears_the_failing_state` |
| A tenant is forgotten with a call under way | `a_sweep_during_a_first_call_keeps_the_tenant` |
| No guard for a call when the backend panics | `a_backend_panic_leaves_no_call_under_way` |
| A failed service call sets no failing state | `service_errors_keep_keys_until_the_bound` |
| No second read of a key file refused for its contents | `a_key_file_seen_half_written_is_read_again` |
| The refusal without Unix owners and modes has another kind | `without_owner_and_mode_the_backend_is_refused` (a unit test of the refusal; the choice of it on such a system is made at compile time and runs only there) |

Not told apart by any test, and why:

- **`is_current` ignores the generation.** A withdrawal or a forget empties the tenant's keys, and every key cached after it has a new serial, so a handle from before never matches a held key's serial; the serial check alone already says no. The generation check is kept: the generation is what keeps a call from before a withdrawal out of the cache (the mutation above that lets it in fails), and checking it here costs nothing.
- **Each tenant's generation starts at the same value.** A tenant forgotten and made again would reuse its first generation, so an old handle could carry the new generation; but its serial is never given again, so it is still not current (`an_old_handle_stays_stale_after_a_forget_and_a_fresh_unwrap` checks that outcome). A tenant with a call under way is never forgotten, so a call from before a forget always sees the changed generation.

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
- **The deadline after the file read** is checked but has no test: the deadline is on the real clock, and a test would have to sleep past it.
- **Side effects of not dumpable.** With the mark set, `/proc/<pid>` entries belong to root and a debugger of the same account cannot attach; checked again when the server first sets it (plan PR 7).
- **Memory beyond attenuo's buffers**: swap, hibernation images and memory snapshots of a virtual machine (ADR-0040 section 3).
