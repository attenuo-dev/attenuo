# Security review, pass 22

- Date: 2026-12-09
- Branch: `feat/byok-kms-wrapper` (base: `90cd84b9` on main, for the review and the fixes)
- Related: [ADR-0040](../decisions/0040-customer-held-encryption-keys.md), [customer-held keys plan](../design/byok-plan.md) (PR 2), [pass 21](security-review-2026-12-09-pass21.md), [ADR-0030](../decisions/0030-upstream-credentials.md) (key file rules), [ADR-0004](../decisions/0004-rust-workspace-layout.md) (crate layout)

## Scope and method

The second step of customer-held encryption keys: the new crate `crates/attenuo-kms` (the `KeyWrapper` interface, `WrapError` and its three classes, the `file` backend, the per-tenant `KeyCache`, the clocks it measures on, and marking the process not dumpable) and its tests. Nothing in attenuo uses the crate yet and `[encryption]` is still refused at start, so no route, record or stored byte changes; the question is whether the cache keeps and drops keys as ADR-0040 section 3 says, and whether the key file is read as safely as the other secret files.

The code was read against ADR-0040 sections 3, 4 and 5 and the file rules of ADR-0030. The attackers are A11 (writes the database, here the wrapped key rows), A13 (the running service, out of scope) and an operator's mistakes (a key file open to others, a key file replaced or removed). Time is moved by a test clock that has a boot clock, an `Instant` clock and a wall clock, so a suspend, a wall clock set forward or back, and the end of each bound are tested without sleeping. Every guard was checked by removing it and seeing a named test fail (the plan's mutation rule); the table is below. Five findings, numbered from SR-146. Two are fixed on this branch; three are accepted with their reasons.

## Summary

| Severity | Found | Fixed (here) | Proposed (maintainer decides) | Accepted |
|---|---|---|---|---|
| Critical | 0 | 0 | 0 | 0 |
| High | 0 | 0 | 0 | 0 |
| Medium | 0 | 0 | 0 | 0 |
| Low | 1 | 1 (SR-146) | 0 | 0 |
| Info | 4 | 1 (SR-147) | 0 | 3 (SR-148 to SR-150) |
| **Total** | **5** | **2** | **0** | **3** |

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| SR-146 | Low | `KeyCache::unwrap` | A call that started before a tenant's keys were dropped could put its key back | Fixed: a drop count per tenant; a call from before the drop returns its key but does not cache it |
| SR-147 | Info | `FileWrapper` | The ADR did not say which key the file backend wraps under; the KEK bytes used directly would be an AES key that a later use could share | Fixed: the AES-256-GCM key is HKDF of the KEK with its own label |
| SR-148 | Info | `WrapErrorKind::UnwrapRefused` | A wrapped key that does not unwrap is key-class, so one changed key row drops the whole tenant's cache | Accepted |
| SR-149 | Info | `KeyCache::unwrap` | During an outage every use of a key past `cache_seconds` calls the key service again | Accepted for the `file` backend; to be revisited with the Vault backend |
| SR-150 | Info | `FileWrapper`, `KeyCache` | `ring`'s key object for the file backend keeps its expanded key unzeroed for the life of the process | Accepted, as ADR-0040 section 3 says |

## Findings

### SR-146: a racing call could put a withdrawn key back (Low, fixed)

- **What it is.** The cache calls the backend without its lock held, so a slow key service holds up only the calls that need it. Without a guard, a call that started before a key-class error of another call (or a `forget_tenant`) and succeeded after it would insert its key into the cache again.
- **Effect.** After a withdrawal, a key of the tenant would stay usable from the cache for another `cache_seconds`, longer than ADR-0040 allows (a key-class refusal drops the tenant's keys at once). Low: it needs a call in flight at the moment of the drop, and that call's own success shows the key service still answered when it ran.
- **Fix.** Each tenant has a drop count, bumped whenever its keys are dropped. A call reads it before calling the backend and caches its key only if the count has not changed. The caller still gets the key it was given.
- **Test.** `a_call_that_started_before_a_withdrawal_does_not_put_its_key_back`: a backend that waits on a channel, a drop while it waits, then the call completes; the key is returned and not cached. Comparing the count with `>=` instead of `==` fails it.

### SR-147: the file backend's wrapping key (Info, fixed)

- **What it is.** ADR-0040 says the `file` backend wraps "with AES-256-GCM in process" and does not say under which key. The plain reading uses the KEK bytes as the AES key.
- **Effect.** None today. But the plan wraps more under the same KEK later (the platform HMAC keys in PR 7, sink blind keys in PR 13), and pass 21 set the rule that no key is used for two purposes (SR-139). A KEK used directly as an AES key would be the one exception.
- **Fix.** The AES-256-GCM key is HKDF-SHA256 of the KEK (salt empty, info `attenuo-kek-file-wrap-v1`); the KEK itself is never a key. The associated data is the ADR's, `["attenuo-dek-wrap-v1", tenant, key_id, purpose]` in canonical JSON. A wrapped key is the 12-byte nonce, the 32-byte encrypted key and the 16-byte tag.
- **Tests.** `round_trip`, `wrong_context_fails` (another tenant, the default tenant, another id, another purpose, every changed byte, a cut or extended blob, another KEK version and another key file each give `unwrap_refused`).

### SR-148: one changed key row drops a tenant's cache (Info, accepted)

A wrapped key that does not unwrap under the KEK and its context is `unwrap_refused`, which is key-class, so the cache drops every key of that tenant. With the `file` backend that is right for a replaced key file. For a single key row changed in the database (A11), it is more than needed: the tenant's other keys are unwrapped again at their next use, one call each, and if the key service is down at that moment the tenant is without keys before `max_unavailable_seconds`. Accepted: whoever can change key rows can already deny service by deleting them, the cost is calls and not data, and the stricter reading fails closed. ADR-0040's amendment of 2026-12-09 lists the kind.

### SR-149: calls during an outage (Info, accepted)

Past `cache_seconds`, each use of a key calls the backend; while the key service is down, every one of those calls fails and the cached key is used. There is no pause between tries, so an outage multiplies calls, and each waits up to its deadline. For the `file` backend a call is a local file read, so this is accepted here. The Vault backend (plan PR 9) brings network calls and the client's own deadlines and is where a pause between tries belongs; it is written down there.

### SR-150: `ring`'s key objects are not zeroed (Info, accepted)

`FileWrapper` keeps the KEK in a zeroed-on-drop buffer and the derived wrapping key as a `ring` `LessSafeKey`, whose expanded key schedule is not zeroed when dropped. The `file` backend holds its key for the life of the process anyway (ADR-0040 section 5), so nothing shorter was ever promised. Unwrapped keys in the cache are zeroed when the last holder drops them.

## Mutations

Each was applied by hand, the named test run and seen to fail, and the change reverted.

| Mutation | Test that fails |
|---|---|
| Keep a tenant's cached keys after a key-level refusal (standard 6) | `a_key_class_error_drops_only_that_tenant` |
| Treat `credential_refused` as key-class | `a_refused_shared_credential_keeps_every_tenants_keys` |
| Measure the bounds on `Instant` alone | `the_bound_holds_across_a_suspend` |
| Measure on `Instant` instead of the boot clock, wall clock check kept | `the_boot_clock_alone_ends_the_bound` |
| Leave out the wall clock check | `the_bound_holds_across_a_wall_clock_jump` |
| Serve a key from the cache up to `max_unavailable_seconds` without a call | `a_refresh_makes_one_call` |
| Drop the key on a service-class error | `service_errors_keep_keys_until_the_bound` |
| No size bound | `the_cache_holds_at_most_max_cached_keys` |
| Let a call from before a drop cache its key | `a_call_that_started_before_a_withdrawal_does_not_put_its_key_back` |
| Leave the purpose, or the tenant, out of the associated data | `wrong_context_fails` |
| Never read the key file again | `the_file_is_read_again_every_interval` |
| Accept a key file that now holds another key | `the_file_is_read_again_every_interval` |
| Allow a bit for others on the key file | `bad_key_files_are_refused_without_key_bytes` |
| Accept a key of 32 zero bytes | `bad_key_files_are_refused_without_key_bytes` |
| Quote the key file's text in the error | `bad_key_files_are_refused_without_key_bytes` |
| Do not mark the process not dumpable | `a_cache_marks_the_process_not_dumpable` |

## Tried and held

- **The three classes.** Service (`unavailable`, `timeout`, `bad_response`) and credential (`credential_refused`) errors keep cached keys until `max_unavailable_seconds` after the last good call; key errors (`key_denied`, `key_not_found`, `key_disabled`, `unwrap_refused`) drop every key of that tenant and no other tenant's. A shared credential refused for two tenants leaves both with their keys.
- **The clocks.** A bound is the larger of the boot clock's time and the distance the wall clock moved, either way. A suspend (the boot and wall clocks move, `Instant` does not), a suspend followed by the wall clock set back, and the wall clock alone moved forward or back by the bound each end it. On Linux the boot clock is `CLOCK_BOOTTIME` through `rustix`; on macOS `CLOCK_MONOTONIC`, which counts sleep there.
- **Recovery.** A good call after an outage or a withdrawal caches the key again and clears the tenant's failing state.
- **The key file.** A regular file of at most 1024 bytes, opened without blocking (a FIFO is refused at once), owned by the server's account with no group or other bits, or by root with group read at most, no setuid, setgid or sticky bit; the base64 of 32 bytes, standard alphabet with padding, one newline at most; not all zero. Every refusal names the file and the rule and holds neither the key nor the file's text (checked for the base64, a prefix of it, the hex and a prefix of the hex, in `Display` and `Debug`). A missing file is `key_not_found`; a file that breaks a rule is `key_denied`.
- **The re-read.** The file is read again when `cache_seconds` old, measured as the cache measures; a removed file, another key, or a mode opened to others is a key-class error from then on, and the first key put back works again at the next call. A new key is not taken up without a restart, so a replaced file cannot silently change the KEK under existing wrapped keys.
- **Not dumpable.** `rustix` sets `PR_SET_DUMPABLE` to 0 with no `unsafe` in this crate. `KeyCache::new` and `FileWrapper::open` do it; a test reads the flag back. A refusal by the kernel is logged as a warning, not fatal.
- **Printing.** `UnwrappedKey`, `KeyCache`, `FileWrapper`, `Wrapped` and the fake key service print no key bytes.

## Not covered

- **Nothing uses the crate yet.** The key ring, the start-up checks (including the refusal of a key file in the database's directory), the metrics and the outage records come with later steps of the plan and get their own passes.
- **The mode rule is written twice.** `attenuo-kms` has its own copy of the key file rule of `attenuo-server/src/tls.rs`, since the crate cannot depend on the server. The two are the same today; a shared home for it would keep them so.
- **Running as root.** The test host ran as root, so the case "group may read, owned by the server's account" ran only in the unit test of the rule, not against a real file.
- **Side effects of not dumpable.** With the mark set, `/proc/<pid>` entries belong to root and a debugger of the same account cannot attach. The server's own reads of `/proc/self` are allowed by the kernel; this is checked again when the server first builds a cache (plan PR 7).
- **Memory beyond attenuo's buffers**: swap, hibernation images and memory snapshots of a virtual machine (ADR-0040 section 3).
