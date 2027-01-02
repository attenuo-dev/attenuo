# Cloud KMS and HSM signers: plan

- Status: proposed, with [ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md). What is built has an As built note under its PR; nothing else is. Revised 2026-12-09 after an architecture review.
- Date: 2026-12-09. Base: `main` at a5861082.
- Shape: the KMS key signs the audit chain directly and certifies short-lived token keys made in memory; AWS KMS, Google Cloud KMS and PKCS#11 behind a backend-neutral core with priority classes and a rate limiter; hand-written HTTP clients; credentials from workload identity through one shared provider per connection.
- Builds on: [ADR-0035](../decisions/0035-external-signer.md) and its Vault backend, [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) for tenant keys.

Section 1 lists what the work touches, read from the code. Section 2 lists the rules every PR keeps. Section 3 is the plan. The reasons are in the ADR. **PR 0 and PR 1 gate the rest**: their results can change the token-signing decision on AWS (ADR section 2; decided on 2026-12-22, after PR 1) and the determinism design (ADR section 5).

## 1. Inventory

| What | Where today | Becomes |
|---|---|---|
| Signer trait, error kinds | `attenuo-token/src/signer.rs` | Two methods with default bodies, `sign_class` and `is_deterministic`; `SignerErrorKind::Throttled` and `MessageTooLarge` (PR 2b) |
| Self-test, secret material | `Issuer::self_test`, `Issuer::secret_material` (`issuer.rs`) | Equality check per backend; `secret_material_path` fallback (PR 2b) |
| Runner, fail-fast, wait bound, pins, metrics | `vault_signer.rs` | `external_signer/core.rs` (PR 2a), classes and limiter (PR 2b) |
| Vault calls; `429` as `Unavailable` | `vault_signer.rs` | `external_signer/vault.rs` (PR 2a); `429` as `Throttled` (PR 2b) |
| Audit signer seam | `issuer.detached_signer()` into `open_storage` (`state.rs`) | The audit key's signer (PR 4) |
| Checkpoint keys, audit `kid` check | `IssuerKeys::checkpoint_keys`, `check_external_audit_kids` (skips file keys) | The audit key set; key history for every source (PR 4) |
| JWKS | `IssuerKeys::jwks`, from the snapshot | Plus delegated keys from the store (PR 3) |
| SigV4, S3 credentials | `sink.rs` (`sigv4_authorization`; `S3Deliver::from_config`) | `cloud/aws/sigv4.rs`, `cloud/aws/creds.rs` (PR 5) |
| Tenant keys | `tenancy/keys.rs`: section cloned, one client, thread and window per tenant | Per-tenant rate shares in the limiter (PR 2b); the limiter wired to the tenants (PR 2c); shared provider (PR 9a, PR 9b) |
| Egress | `tenancy/egress.rs` (`is_public` refuses `169.254.0.0/16`) | Start refused when `egress_allow` covers a credential endpoint (PR 5) |
| Approval tokens | signed each time a granted approval is shown | Cached (PR 11) |

## 2. Rules for every PR

- Independently mergeable. With no new section in the config, behaviour is unchanged and the existing suites pass without edits other than added cases. PR 2b is the one exception and lists its behaviour change (Vault `429`) in the CHANGELOG.
- A new section is refused at start until the PR that makes it work; `[issuer.aws_kms]` and `[issuer.gcp_kms]` are refused with tenancy on until PR 9a and PR 9b.
- `Refs: ADR-0041` in each commit. New error codes in `ERROR_CODES` and the docs table; new metric labels in the metrics guard; new config keys in `config.md` and the reference config.
- No literal that looks like a key, an ARN with an account number, a token or a credential in tests or docs: build them at run time.
- **Mutation checks.** Each PR lists hand-made mutations and the test that fails for each; applied and reverted locally, never committed. The standard set:
  1. skip the backend's check of a returned signature against the pinned key;
  2. accept a public key whose `kid` is not in `expected_kids`;
  3. accept a key of the wrong type, algorithm, Region or partition;
  4. retry a `bad_signature` or a non-throttling `4xx`;
  5. let a token-class failure open the audit-class window, or the reverse;
  6. let the wait of one signature exceed the bound, or let a token-class request wait for the bucket;
  7. follow a redirect, send a credential or bearer token over plain HTTP off the allowed literal addresses, or to an endpoint outside the allowed hosts;
  8. put a credential, token or delegated private key into a log line, error, audit record or `Debug` output;
  9. publish the audit key in the token JWKS.
- **Must not break, for all PRs.** The file key path byte for byte; the Vault suite (with PR 2b's stated change); `scripts/live-vault-smoke.sh` and `scripts/live-minio-tls-sts-smoke.sh` where they can run; the audit signer thread's bounds (ADR-0035 amendment).
- Security-critical PRs (marked below) get their own review pass under `docs/research/`, linked from `docs/status.md`.

## 3. Phased plan

```
PR 0 (live probe) --+
PR 1 (sizes) -------+--> decision gate (ADR section 2, section 5)
PR 2a (move) --> PR 2b (classes, limiter) --+--> PR 3 (delegated keys) --+
                                            +--> PR 4 (audit key) -------+
                                            +--> PR 2c (tenants' limits), before PR 9a and PR 9b
PR 5 (AWS creds) ---------------------------+--> PR 6 (AWS KMS) ---------+--> PR 9a (AWS tenants)
PR 7 (GCP token) ---------------------------+--> PR 8 (GCP KMS) ---------+--> PR 9b (GCP tenants)
PR 2b --> PR 10 (PKCS#11)
PR 11 (approval cache) independent
PR 12 (docs, runbooks, live runs) last of these
ADR-0047 --> PR 13a, 13b --> 13c (needs PR 4, PR 6, PR 11), 13d (needs PR 8 or PR 10), 13e
```

1. PR 0, PR 1, PR 2a, PR 5, PR 7 and PR 11 can start at once.
2. PR 3 and PR 4 need PR 2b. PR 6 needs PR 3, PR 4, PR 5 and the gate. PR 8 needs PR 3, PR 4 and PR 7.
3. PR 9a needs PR 6; PR 9b needs PR 8. PR 10 needs PR 2b. PR 12 is last of these: it does not wait for PR 13. PR 13 (tokens signed directly with ES256) needs ADR-0047 accepted, which it is since 2026-12-24. Its step for AWS, 13c, needs PR 4, PR 6 and PR 11, and waits for neither PR 8 nor PR 10. 13d needs the backend it is for.

### PR 0. A live probe against real accounts

- **Scope.** `scripts/kms-probe.sh` (not in CI): with AWS or GCP credentials present it creates one Ed25519 key, and for each backend found reports: determinism (one message signed 20 times); the AWS 4,096-byte boundary and the GCP `data` limit (bisect up to 64 KiB); latency (p50, p99 of 200 signatures); the throttling error's shape at a small burst within a set cost cap; the KMS JSON headers, the STS answer shape, the container and metadata answer shapes; `GetPublicKey` on a disabled key; the multi-Region key id prefix; whether a `Sign` or `asymmetricSign` appears in CloudTrail or Cloud Audit Logs with default settings (polling with a deadline). It deletes or schedules deletion of what it made and prints a summary that goes into ADR section 10. Skips with exit 0 without credentials.
- **Tests.** The script's own dry run with no credentials (skips cleanly).
- **Must not break.** Nothing.
- **As built.** `scripts/kms-probe.sh` exists, with `scripts/test-kms-probe.sh`, which runs it against stand-ins for `aws`, `gcloud` and `curl` and is not wired into CI. The live run has not happened: the gate stays open and ADR section 10 is unchanged. It signs through `curl` (SigV4 for AWS, a bearer token for GCP) so that status, headers and timings are the service's own, and it makes the AWS key multi-Region to see the key id prefix.

### PR 1. Measure signing-input sizes (gate)

- **Scope.** A test in `attenuo-token` that builds tokens over a grid (depth 1, 2, 3, 5, 8; 1, 5, 10, 20, 50 capabilities; plain and with one `one_of` constraint) and an approval token, and writes the table of JWS signing-input sizes, replacing the estimate in ADR section 2. It asserts checkpoint, anchor, `ou_sig`, certification and self-test messages are under 256 bytes.
- **Gate.** If realistic tokens (owner's call on what is realistic, recorded in the ADR) fit in 4,096 bytes with a quarter to spare, the ADR is revised to offer direct mode on AWS; otherwise delegated keys stand.
- **Must not break.** Nothing; it adds a test.
- **As built.** `crates/attenuo-token/tests/signing_input_sizes.rs`, with the recorded sizes in `tests/fixtures/signing-input-sizes.txt` (its header says how to write them again), and `crates/attenuo-audit/tests/signed_message_sizes.rs` for the audit log's messages, which `attenuo-token` cannot reach. The tables are in ADR section 2. The gate was decided on 2026-12-22: the maintainers read an agent with ten constrained tools that delegates once as realistic, and it needs 4,923 bytes, so delegated keys stand on AWS, as the owner accepted that day (ADR section 2, "Tokens on AWS"). Where the build differs from the scope:
  1. Not every message is under 256 bytes. Self-test, secret material and checkpoints are. A prune anchor is up to 397 bytes. `ou_sig` covers the capabilities of hop 0 and grows with them (6,850 bytes at 50 constrained capabilities); delegated keys sign it locally, direct mode asks the key service.
  2. The certification statement does not exist yet: PR 3 measures it.
  3. Also measured: the delivery rows, key ceilings and records of the digests in force that a Postgres store signs with the same key as checkpoints. The last grew with the number of tenants and passed 4,096 bytes at 19 tenants. From schema 25 on it has at most 937 bytes ([tenancy design](tenancy-enable-and-import.md), section 4.14), so PR 6 and PR 9a have nothing to handle there.
  4. The grid also gives the largest capability count that fits in 4,096 and in 3,072 bytes at each depth.

### PR 2a. Move the core out of the Vault backend (refactor)

- **Scope.** `external_signer/core.rs` and `external_signer/vault.rs` from `vault_signer.rs`, with the private `Backend` trait (`read_listing` with `Wanted::Latest` or named versions, so Vault's listing messages and `"latest"` stay). No behaviour change: same messages, metrics, kinds, and Vault's `429` still `Unavailable`.
- **Tests.** `tests/vault_signer.rs` and the moved unit tests, unchanged and green.
- **Mutations.** Standard 1 and 2 on the moved pin code.
- **Must not break.** Every Vault message, metric and refusal, byte for byte.
- **As built.** `crates/attenuo-server/src/external_signer/`: `core.rs` (the thread, the retries and the bound, the fail-fast window, the pins, the signature check, the metrics) and `vault.rs` (the section's checks, the token, the HTTP calls, the parsing of the answers, the words of the messages). `state.rs` calls `external_signer::vault::connect`; there is no re-export under the old name. Choices, and where the build differs from the ADR's sketch:
  1. `Backend::read_listing` and `sign_once` are `async`. The calls of one signer share a single-thread runtime, so a call that blocks would make every other signature wait for it. PKCS#11 (PR 10) has only blocking calls and needs threads of its own.
  2. `Backend::refresh_credential` is new: the core allows one more attempt after a `denied`, and only the backend knows how to read its credential again (for Vault, the token file).
  3. `Backend::WORDS` is new: the messages the core gives name the config section and the service (`[issuer.vault]`, "Vault signs again"), so the backend holds them as whole sentences. `pin` returns why it refused, and the backend words that too.
  4. `max_message` is left to PR 2b, which adds the refusal that reads it.
  5. `Listing` always has a `latest`, as Vault does. A backend without one (AWS, GCP, PKCS#11) needs it optional: PR 6 or PR 8 makes that change. (Done in step 10a, for PKCS#11.)
  6. `Wanted::Named` holds a list, of which the first version signs. Vault gives one version and lists them all whatever is wanted.
  7. The log lines keep the target `attenuo_server::vault_signer`, the module they came from, since it is part of each line and operators filter on it with `RUST_LOG`. PR 6 decides on a target for more than one backend and lists the change in the CHANGELOG.
  8. Each mutation was applied, the tests run, and the change reverted:

     | Mutation | Tests that fail |
     |---|---|
     | Standard 1: the core takes a signature that does not verify under the pinned key | `a_signature_that_does_not_verify_is_never_used` (`tests/vault_signer.rs`). The issuer's own check still refuses the signature; the test fails because it is no longer counted as `bad_signature` |
     | Standard 2: a signing version whose `kid` is not in `expected_kids` is accepted | `latest_signs_with_a_new_version_only_once_it_is_pinned`, `startup_refuses_what_it_cannot_serve` (`tests/vault_signer.rs`), `only_pinned_versions_are_trusted_and_the_signing_one_must_be` (unit) |
     | Standard 2: another listed version whose `kid` is not in `expected_kids` is trusted | `a_rotation_in_vault_goes_in_force_by_pinning_and_reloading` (`tests/vault_signer.rs`), `only_pinned_versions_are_trusted_and_the_signing_one_must_be` (unit) |

### PR 2b. Classes, rate limiter, throttling, determinism fallback. Security review.

- **Scope.** Signature classes (audit, token) with a fail-fast window each; a token-bucket limiter (`max_signatures_per_second`) with a reserved audit share; per-tenant rate shares for the token class; `SignerErrorKind::Throttled`, which opens its class's window; Vault `429` as `Throttled`; a message-too-large refusal that never opens a window; the self-test's equality check made per backend and `secret_material_path`; `/readyz` `checks.signer` per class.
- **Tests.** A token-class outage leaves checkpoints signing; an exhausted bucket fails token signatures at once and leaves the audit share; one tenant at its share cannot take another's; throttling opens only its class's window and a probe closes it; an over-long message counts nothing; a hedged in-memory signer passes with `secret_material_path` and is refused without it.
- **Mutations.** Standard 4, 5, 6; give the audit class no reserve; let an over-long message open the window.
- **Must not break.** The Vault suite except the `429` cases, which are updated and listed.
- **As built.** `SignatureClass` is in `attenuo-token`; `external_signer/limiter.rs` holds the limiter and `external_signer/secret.rs` the secret from a file. The Vault suite had no `429` case, so none changed; one test changed because of the split windows (`vault_down_mints_nothing_fails_fast_and_the_server_recovers`: the first checkpoint after a failed token signature now asks Vault). Choices, and where the build differs from the scope above:
  1. **The class.** `ExternalSigner::sign_class(class, message, deadline)` has a default body that calls `sign` or `sign_by`, so a signer written before it works. `DetachedSigner` signs as audit: it is what signs the checkpoints and anchors of every chain (the default one, the tenants', the platform's) and, on Postgres, the delivery rows, the key ceilings and the records of the digests in force. `Issuer` signs everything else, as token. A signature with no class is a token's.
  2. **The order.** The message's length, then the window of the class, then the limiter, then the call. What one of them refuses was never asked, so it counts nothing as a failure and opens no window. A probe that finds no slot leaves the window as it was, and the next request is the probe.
  3. **The bucket** holds one second's worth, so in any `t` seconds at most `rate` x (1 + `t`) requests are sent. An operator who sets the limit equal to a hard quota can pass it by a burst: the guide says to stay below. Each node has its own bucket. (A keys reload started a new one, full, until PR 2c, which also lets the self-test of the platform's signer owe two slots.) Reading the key at start and at a reload takes no slot.
  4. **The minimum is 5.** The reserve is a fifth, at least 2, so 5 leaves 3 slots for tokens: what a start signs at once (the self-test's two signatures and the secret material), none of which waits. At 2 the token class would have nothing, and at 3 or 4 no server could start.
  5. **Every request takes a slot**, a retry and the request after a credential read again included. When there is none for a retry, the signature ends with the error the service gave.
  6. **The limiter's wait is inside the bound** of one signature (2,500 ms, and the audit log's signing budget). When the wait left less than one attempt's `timeout_ms` and no answer came in it, the result is `throttled` and opens no window: too little time was given to say that the service failed. The requests sent then are not in `signer_requests_total`.
  7. **Tenant shares.** Each tenant earns credit at (unreserved rate) / tenants, up to one second of it, at least one slot. It starts with none, so registering again gains nothing. A tenant without credit may take only what the others' credit leaves, and gives up the part of a slot it had saved. The promise needs at least as many unreserved slots a second as tenants, and an audit log that signs no more than its reserve; above that, tenants with credit compete for what there is.
  8. **Wiring the tenants: done in PR 2c.** Until then each tenant's signer would have had a limiter, and the whole rate, of its own, so `max_signatures_per_second` was refused with `[tenancy.vault]`.
  9. **`secret_material_path` has no config key yet.** `external_signer::secret::key_secret(issuer, path)` is the seam, and `state.rs` calls it with `None`. The first backend that PR 0 finds not deterministic adds the key to its own section (PR 6, PR 8 or PR 10) by setting `Backend::DETERMINISTIC` to `false`. The file is read by the rules of a private key file, holds 32 to 4,096 bytes, and is used as it is. A file set for a deterministic key is refused, as it would not be read.
  10. **`signer_message_too_large`** is `400 invalid_scope` for a token, as the other tokens that would be too large (`ChainError::TooLarge`), and the exchange is recorded as refused. For a message of the audit log it is `500 server_error`: nobody's request can mend it. It is not a value of `signer_requests_total`, since the service is never asked.
  11. `Retry-After: 1` is new on every `503 signer_unavailable`; there was no such header before.
  12. The log lines keep their text and gain a `class` field.
  13. **The core holds the pins and the bound.** `external_signer/pins.rs` holds `pin` and `Pinned`, whose fields are private to it, and `Signer::new` takes its keys only as a `Pinned`, so a backend cannot sign with a version it did not check. `Link::start` refuses a `timeout_ms` and `max_attempts` that let one signature wait more than 2,500 ms, whatever the backend's own check of its section let through.
  14. **Known limits.** The slots of a root token's two signatures are taken one by one, so far past the limit most root tokens get one slot and fail on the second. An identity token or actor token that was already used is found out after the token is signed. The guide says to set `[limits] token_requests_per_minute` with the limit. On Postgres the record of the digests in force is signed inside its transaction, so the limiter's wait happens there too, inside the bound.
  15. Each mutation was applied, the tests run, and the change reverted. Tests with no file named are unit tests of `external_signer`:

      | Mutation | Tests that fail |
      |---|---|
      | Standard 4: a signature that does not verify is asked for again | `a_refusal_and_a_bad_signature_are_not_asked_again` |
      | Standard 4: a `4xx` is asked for again | `a_refusal_and_a_bad_signature_are_not_asked_again`, `one_failed_request_is_retried` (`tests/vault_signer.rs`) |
      | A `throttled` answer is asked for again | `a_throttled_service_closes_the_window_of_its_class`, `a_refusal_and_a_bad_signature_are_not_asked_again`, `a_vault_that_is_asked_too_often_is_not_asked_again` (`tests/vault_signer.rs`) |
      | Vault's `429` is `unavailable` as before | `a_vault_that_is_asked_too_often_is_not_asked_again` (`tests/vault_signer.rs`) |
      | Standard 5: both classes share one window | `a_failing_class_leaves_the_other_one_signing` and three more unit tests, `an_outage_of_one_class_leaves_the_other_signing` and two more (`tests/vault_signer.rs`) |
      | `DetachedSigner` signs as token | `detached_signatures_are_of_the_audit_class`, `each_signature_is_asked_for_in_its_class` (`attenuo-token`) |
      | Standard 6: a token signature waits for the bucket | `tokens_leave_the_reserve_and_are_refused_at_once`, `the_limiter_refuses_tokens_without_opening_a_window` and four more unit tests, `the_limit_holds_tokens_back_and_leaves_the_audit_log_its_part` (`tests/vault_signer.rs`) |
      | Standard 6: the limiter's wait is added to the bound | `the_limiters_wait_is_part_of_the_bound`, `a_wait_that_leaves_too_little_time_opens_no_window` |
      | Standard 6: an audit signature waits for a slot past its deadline | `an_audit_signature_waits_for_the_next_slot_and_not_past_its_deadline`, `the_limiters_wait_is_part_of_the_bound` and three more |
      | The audit class has no reserve | `the_reserve_is_a_fifth_and_at_least_two`, `tokens_leave_the_reserve_and_are_refused_at_once`, `threads_together_never_get_more_than_the_rate` and six more |
      | The audit reserve is lent to a tenant past its share | `a_tenant_at_its_share_leaves_the_others_theirs`, `the_reserve_is_a_fifth_and_at_least_two` and seven more |
      | A tenant past its share takes another's credit | `a_tenant_at_its_share_leaves_the_others_theirs`, `signers_share_one_limiter` |
      | A tenant that borrows a slot keeps what it had saved | `a_tenant_with_credit_gets_all_of_it` |
      | A message that is too long opens the window | `a_message_too_long_counts_nothing` |
      | A refusal by the limiter opens the window | `the_limiter_refuses_tokens_without_opening_a_window` and two more, `the_limit_holds_tokens_back_and_leaves_the_audit_log_its_part` (`tests/vault_signer.rs`) |
      | An answer cut short by the limiter's wait opens the window | `a_wait_that_leaves_too_little_time_opens_no_window` |
      | A probe without a slot leaves `probing` set | `a_probe_without_a_slot_leaves_the_next_one_to_probe` |
      | A retry takes no slot | `a_retry_takes_a_slot`, `the_request_with_a_new_credential_takes_a_slot` |
      | The request after a credential read again takes no slot | `the_request_with_a_new_credential_takes_a_slot` |
      | A request the window refuses takes a slot | `a_probe_without_a_slot_leaves_the_next_one_to_probe` and seven more |
      | A signer that is not deterministic is accepted without the file | `a_hedged_signer_needs_the_file` |
      | A signer that says it is deterministic and is not passes the self-test | `a_hedged_signer_must_say_so_and_gives_no_secret_material` (`attenuo-token`) |
      | A limit below 5 is accepted | `the_section_is_checked_before_anything_is_read` |
      | A field of `Pinned` is open to the other modules, or `Signer::new` takes bare versions | `a_pinned_key_is_made_by_pin_alone` |
      | `pin` does not hold the signing version to `expected_kids` | `only_expected_kids_are_pinned`, `only_pinned_versions_are_trusted_and_the_signing_one_must_be` |
      | `pin` trusts the other versions it does not find in `expected_kids` | the same two |
      | The core starts with any wait | `no_backend_starts_with_a_longer_wait` |
      | `/readyz` and the metrics take one class for the other | `signer_metrics_are_kept_by_class`, `an_outage_of_one_class_leaves_the_other_signing` (`tests/vault_signer.rs`) and three more |

### PR 2c. One limit for every signer, time limits under the tenants reload lock, a limit on a tenant's own reloads

- **Scope.** The limiter of PR 2b shared by the default tenant, the platform chain and every tenant (`[tenancy.vault]`); the reads of files that the reloads of tenants make under their common lock, each with a time limit; the same for the reads of tenants' keys; `[limits] tenant_reloads_per_minute`. `[tenancy] enabled = true` stays refused at a real start.
- **As built, the limit.**
  1. **One `Limiter` for each server** (`AppState::signature_limiter`), made at the start from `[issuer.vault]`, `[issuer.gcp_kms]` or `[issuer.pkcs11]` before any signer and never replaced, also when a keys reload moves the key from one key service to another. The rate is a value inside it, and may be none. So a signer that a request still holds, the one that replaces it and those of the tenants, whose connection settings are the ones of the start, all go by the rate in force. The alternative, a new limiter at each change, would leave the signers that are there on the old one.
  2. **Every signer of a key at a key service takes a share by name** (`default`, `platform`, or the tenant's), also when there is no limit, so that a limit added later holds for it. Two signers of one name have one part.
  3. **A change of the rate adds no slots** (`Limiter::set_rate`). What came in before it came in at the old rate, and what is there is held to a second's worth of the new one, so no span of time gets more than the higher of the two rates allows. The reserve is that of the new rate from then on, so after a raise tokens wait until it has come in: up to 1 s at the lowest limits, a fifth of a second from about 50 on. The longest is from 5 to 6: 0.5 s for a token, 0.83 s when the reload also owes the two slots of its self-test (7), and 1 s for a root token, which takes two. A limit where there was none starts full, as at a start. The change is made in the same step as the swap of the default tenant's keys (`change_memory`), so a refused reload changes nothing, and a failed takeover puts the rate back with the keys.
  4. **Who has a part follows the keys in force, not the signers in memory** (`AppState::signers_changed`, after each change of the tenants served or of the default tenant's keys). A tenant that is removed, disabled or left with no keys has none from that reload on, though a request may still hold its signer. Tenants with key files never have one. The platform chain signs only its checkpoints and anchors, which use the part of the audit log, so it does not count in the division.
  5. **A limit that is too low warns and refuses nothing.** Too low means that less than one signature a second is left for each tenant. Every enabled tenant whose key is in Vault counts here, those without keys now too: a tenant that got none for lack of slots must not make the limit look high enough. The reserve of the audit log holds all the same and the tenants compete for the rest, while a refusal would stop a server, or keep a new tenant out, over a number that may do for the load there is. The log says it when it begins and when it ends; the answers of the keys reload and of the tenants reload have it in `warnings`, with the lowest limit that is enough and with what it means for a takeover.
  6. **A keys reload whose file has none of `[issuer.vault]`, `[issuer.gcp_kms]` and `[issuer.pkcs11]`** leaves the limit as it is: the tenants still sign through the connection of the start. One that moves the key from one of them to another puts the limit of the new section in force with the new key, as any change of it (3); the services have quotas of their own, and one limit for both errs on the safe side for the moment in which a request still holds the old signer.
  7. **The platform's own signer never waits for its self-test** (`Share::connecting` of `default` and `platform`: a start, a takeover, a keys reload by an admin). The reload may be what raises a limit that is too low, or what replaces a key that must go, so it cannot depend on what the audit log asks for. A slot that is not there is owed, and the next ones that come in pay for it before anyone gets another. Trying the new key at the higher of the two rates was the alternative; it does nothing for a rotation at the same limit. The debt is at most the two signatures of a self-test, and that line comes back at half the rate. So:
     - in any `t` seconds at most `rate` x (1 + `t`) + 2 requests are sent;
     - after one reload an audit signature waits for at most three slots, 0.6 s at the lowest limit of 5; with reloads sent one after another without end at most half of what comes in pays for the slots they owed, and it waits at most 1.2 s. The half is of the owed slots only: a reload that finds two slots or more takes one as it is, and the audit log waits for none then;
     - one signature may take 2.1 s with the default `timeout_ms` and `max_attempts`, so no checkpoint fails for a reload. Only settings that leave a signature less than that wait can make one fail, and a checkpoint is tried again.
  8. **A tenant's signer that is being connected waits for its slots** as long as the read of the tenant's key may take (5 s, `key_reload::KEY_READ_DEADLINE`), and may take from the reserve all but one slot. It takes the slots of its two signatures together: of many tenants read at once, each would otherwise take one, and fail for the other. They come off the tenant's own credit first. The time one signature may take begins after the wait. What still does not fit, at a start, at a tenants reload and at a **takeover**, which connects every tenant again (and signs a self-test only with the tenants' keys that this node has not tested before, [tenancy design](tenancy-enable-and-import.md) section 4.14): in each 5 s about 2.5 x the limit of tenants get their keys, and 10 x the limit in the 20 s there are for all. A limit that gives no warning is enough for all of them. Below it, the tenants that got none are in `without_keys` (after a takeover: in the log, and in `GET /admin/tenants`), have no routes, and get their keys at the next tenants reload that has slots for them.
  9. **The answer of a keys reload names the limit when it changed**: `max_signatures_per_second` and `previous_max_signatures_per_second`, `null` for none, in the answer, in the arguments of the audit record and in a log line. The names follow `signing_kid` and `previous_signing_kid`. When it did not change, both are left out, so the record of a reload that is about keys alone is as before.
  10. **`signer_rate_limited_total` has no tenant label.** Who is refused at a given moment depends on what the others leave, so the series would name a tenant for the load of another; `tenant_requests_rate_limited_total` counts what a tenant is refused by limits of its own.
- **As built, the time limits.**
  11. The table in the module `tenancy::reads` has every read under the lock that the tenants reload, the guard reload, a tenant's policy reload, a retire and the operators reload share, and the ones of the two keys reloads under their own locks (20), each with its limit and what happens when it is late. A read goes on after its limit, on a thread nothing waits for. At most 64 reads of tenants' files may be under way for the reloads and 64 for the tenants' routes, so that a mount that is gone cannot take the threads the store works on, and at most two of one tenant's in each, so that a few tenants whose files hang leave room for the others. The two of the routes are for the files as one tenants reload checked them, since after another one they may be other files on another disk. All of them together are four for one tenant (`reload_reads::MAX_UNENDED_FOR_ROUTES`), or a tenant whose files hang would take two more of the 64 with each tenants reload, and in the end every other tenant's. The price of that bound: four of them that never end (a mount that is gone, and was replaced later) keep the tenant from being built, although its files are fine again, until one of them ends or the server restarts. A restart clears every count of this list. A read that gave its result, or that panicked, counts no more from then on: a read on a thread of its own is marked as ended before its result is sent, and not when the thread is gone.
  12. **Only reads are under the limits.** A tenant's files are read first (`spec::read`), then checked from those bytes with no limit (`ReadTenant::check`): a policy set that takes long to validate is no file that hangs, its size is capped, and a start does the same work. The time of all the tenants together stands still while any check runs. One thing is parsed with the reads: `tenant.toml`, which names the other files. It is bounded in size and refers to nothing outside itself.
  13. **5 s for one tenant, 10 s for all with the list of the directory, 16 at once.** When the time for all is up, the next reload begins with the first tenant that did not get its own 5 s, so under a mount where many hang it is not always the last by name that go without. A tenant that is late at a tenants reload is refused as one whose files do not load, and keeps what it had.
  14. **A guard reload names the tenants it could not read in `not_checked`**, apart from `stopped`, which holds those the new guard does not fit. Nothing is known of them yet: each is checked with the new guard when its state is built again, before it answers a request (`TenantRegistry::built` hands out no state whose engine has another guard than the one in force, and `routes::resolve` looks once more after a build), and `complete` is false.
  15. **The limits do not add up to the 60 s of a takeover**, and none was made shorter for that: a limit that lets all of them together fit would refuse files that are only slow, on every reload, for a case where nearly every file is late at the same time. One read that hangs costs the takeover its own limit or fails it with an error that names it. A takeover in which many are late fails at its 60 s: nothing of it stays in force, the node steps down, and a takeover is tried again, by this node or another. The last step, the delegated token keys (`take_token_keys`, PR 3c), has up to 10 s more. It is no part of that sum: it waits for half of the time that is left at most, and past that the node serves without such a key until its thread has made one, so it fails no takeover.
  16. **A tenant's routes** wait for its files too, when its state is built at a request. That read has the 5 s of a tenant's read, and a late one fails the build: `404 tenant_unknown` on every route, as for files that do not load, with the wait before the next try that every failed build has. A tenants reload lets the files be read again at once, while fewer than four of these reads of the tenant have not ended (11). With four, no reload helps: the log line of the failed build says so, and that a restart of the server clears it. A SPIFFE state file that the build finds unused is set aside with the same limit, and a late one does not fail the build. The requests that come meanwhile wait for the one build.
  17. **The notifiers and export sinks of the tenants** are brought in line after a change, under the same lock. A tenant whose sections and files are as they were (the digests of the last tenants reload say so) is not read at all; the others have 5 s each and 10 s together, and a late one keeps the workers it had until the next change.
  18. **The names confirmed to be served again**: their keys have 5 s each, and 10 s together, so one name cannot use all of the time. A name past that is refused, says so, and is tried again at the next tenants reload.
  19. A tenants reload that cannot read its directory writes no audit record, as before, whether the read fails or is late. The guard reload and a tenant's policy reload record a late read as a `deny`, as their other refusals. A tenant's policy reload answers it `503 tenant_files_not_read` with `Retry-After: 5`, the time of one read, and not `500`: nothing is wrong with the request or the server, and the same request may pass once the files answer.
  20. **The keys reloads read under locks of their own, for 10 s at most** (`RELOADED_KEYS_LIMIT`): a tenant's keys reload (`tenancy::key_reload`) its keys, under that tenant's lock, and the platform keys reload (`tenancy::platform_keys`) the platform chain's, under its own. It is the time the default tenant's keys reload gives its key files, and twice what a takeover gives one tenant, since a keys reload is how a key goes that must go at once. A late read is refused as a key that cannot be read, `422` `key_file_unreadable`, or `keys_signer_failed` for a key in Vault, with the `deny` record of every refusal; the keys in force stay, a tenant with none still has none, and what the read gives later is dropped. A tenant's late read is logged and counted (`tenant_key_reads_late_total`), the platform chain's is logged. After the read, the steps on the store have the store's own limits.
     - **A takeover** takes each tenant's lock before it reads the tenants' keys again, so it waits for a keys reload of an earlier term. That reload holds the lock for 10 s when its read hangs, or, when its read ends just in time, for up to 20 s more while it reads the keys of the tenants that have none. With the 5 s of the platform chain's key (below) and the 20 s of the takeover's own reads that makes 55 s of its 60. A takeover whose rollback check reads the platform chain's key as well may need 5 s more; when it does not fit it is tried again. The build fails when these numbers no longer fit. The delegated token keys come after them and wait for half of what is left, so 2.5 s in that case and 10 s at most. A takeover does not take the lock of the platform keys reload.
     - **Reloads that wait in line do not add up.** A takeover may stand behind any number of reloads of the term before it, and each could read for nearly its whole limit. So a keys reload asks whether it may still change anything (`key_reload::may_still_change`) as soon as it has the lock and before it reads: those of an ended term answer `503 not_leader`, read nothing and write nothing. The takeover waits for the one that reads when it begins. The tenants reload, the guard reload, a tenant's policy reload and the operators reload do the same with the lock they share, which a takeover takes too, and so does the platform keys reload with its own. A test of the sources (`every_reload_under_a_lock_of_the_tenants_asks_for_its_term_first`) fails for one that takes such a lock and does not ask.
     - **The platform chain's key at a takeover** is read, or on a pending store made, by the takeover itself. The full rollback check reads it too: for a node that has none yet, and again when the key a node has does not verify the sink's newest checkpoint, since the leader may have replaced it (`platform::read_keys_again`). At a reconnect that is on the thread that renews the lease. Each has 5 s for it (`platform::in_time`) and fail with `platform_key_unavailable` past that; the takeover is tried again. At most eight of these reads may be under way, and no read that an admin starts counts with them.
     - **The reads that have not ended** are counted apart from a tenant's files: two for one tenant, 64 for all, and eight for the platform chain. The keys are kept in another place than the files a tenants reload reads, so with one count either reload would be refused for files that it does not read.
  21. **Every other read of tenants' keys has the same two bounds, by who asks for it** (`reload_reads::GROUPS`): the claims a tenant's keys reload is settled against, which the admins of any tenant can start; the first keys a tenants reload reads; the keys of a name to serve again or to retire; and the keys a **takeover** reads. Nothing else counts with a takeover's, because a takeover takes the keys away from a tenant that it cannot read, so no read that an admin left hanging, of a tenant or of the platform, may cost it one. The limits of these reads stay as they were: 5 s for each, 16 at once, 20 s for all.
     - A read that is not run, because two of the same tenant's or 64 of all have not ended, counts as late: the tenant has no keys, the log and `tenant_key_reads_late_total` say so, and a keys reload that needs the claim is refused for now.
     - **The tenants whose earlier reads have not ended are read last**, so that they do not use up the 64, the 16 or the 20 s before the others were read.
     - Only a takeover's own earlier reads can refuse it one: 64 of them that hang, from takeovers of the same process under a mount that keeps the keys of 32 tenants or more, leave no read for any tenant until one ends.
     - Six kinds of reads with 64 each leave 128 of the 512 blocking threads to the store when all of them hang. The build fails when that no longer holds. The keys of names are read on threads of their own.
  22. **All the reads of one policy reload of a tenant have 10 s together** (`reads::POLICY_READS_LIMIT`), and each still 5 s at most. There are up to five, so with a limit each the reload could hold the lock that every tenant's reloads wait for five times as long. The time stands still between two reads, while the policies are checked, as for the files of all tenants (12).
  23. **What a tenants reload of many healthy tenants takes**, measured with an optimised build, four processors, a local disk, and tenants with 5 KB of policies each (three runs; the first reading of each has the files out of the cache):

      | Tenants | Reading the files alone | The whole reload | The most of the 10 s used |
      |---|---|---|---|
      | 64 | 6 to 15 ms | 1.0 to 1.1 s | 6 ms |
      | 256 | 24 to 65 ms | 3.3 to 3.8 s | 11 ms |
      | 894 | 57 to 106 ms | 11.7 to 16.5 s | 16 ms |
      | 256, each tenant's read 100 ms slower | 1.6 s | 3.6 to 4.9 s | 1.6 s |
      | 894, each tenant's read 100 ms slower | 5.7 to 5.8 s | 11.1 to 14.5 s | 5.6 s |
      | 256, each tenant's read 500 ms slower | 8.0 to 8.1 s | 9.8 to 10.5 s | 8.0 s |

      The 10 s for all are safe for a healthy disk by a factor of several hundred: nearly all of the time is the checks, which do not count. No number of tenants is stated as the most a server takes; with the default shares of `[limits]` a server starts with 896 at most. Read 16 at once, the limit is reached when the mean read of a tenant's files takes more than 2.5 s for 64 tenants, 0.6 s for 256 or 0.18 s for 896; those left out keep what they had and come first the next time. A limit that grew with the number of tenants would let a mount that is gone hold the lock for longer the more tenants there are. The checks are what a takeover's 60 s have to allow for with many tenants.
- **As built, the limit on a tenant's own reloads.**
  24. **A key of `[limits]`**, `tenant_reloads_per_minute`, as the other rate limits have, on by default: the work is the platform's, so a server without the key needs the bound too. Ten: a rotation is two or three reloads, and each may first be refused and sent again with a flag. It holds for the keys reload and for the policy reload of a tenant, each counted apart, so that a script that reloads policies all day does not keep a key from being replaced.
  25. **One count of each for each tenant**, on the main listener, `[admin] listen` and the console together, whichever admin of the tenant asks. It is taken first in the two handlers, before a lock or a read, so that a refused reload costs the others nothing, and so after the gate: a request that is not signed in, whose role is too low, or that belongs to another tenant uses up nothing. A tenant that used its ten up waits a minute at most, also with a key that must go at once; the operator of the server can take away the operator whose script does it and is not counted.
  26. A takeover and the reloads of the platform and of the default tenant do not pass these handlers and are not counted.
  27. The answer is `429` `rate_limited` with `Retry-After`, logged once a minute for the tenant, counted in both rate limit series, and not recorded in the audit log, as the other limits.
- **As built, what the parts cost each other.**
  28. **What was added to the reads by the owner and mode rules of tenants' key directories** (the opening and the checks of each directory, of `previous/` and of each file) runs inside the reads of keys above, on the same thread, so it has their limits. The checks of an import's pin and of the store's mark for tenancy read the config in memory and the store, and no file. The cluster report has 5 s for each of its reads and holds no reload's lock.
  29. **A refused token costs little, however many tenants there are.** All signers go through one lock, and a burst of tokens is mostly refusals. The bucket keeps the sum of the credits and brings in what each tenant earned only when it matters: a token that finds only the reserve, or nothing past what other tenants are owed, is refused from the sums alone. Only a token that may be let through brings every tenant's credit up to date. Measured with an optimised build at 1200 signatures a second, on a busy machine:

      | Tenants | A refused token, before | after | A token let through, before | after |
      |---|---|---|---|---|
      | 64 | 3.2 us | 0.1 us | | |
      | 256 | 17 to 19 us | 0.1 us | | |
      | 896 | 108 to 112 us | 0.1 us | 108 to 119 us | 9 to 14 us |
  30. **A keys reload signs for more than its own key.** A `kid` that two tenants claim is settled over the keys of all of them, those with none in force included, so the reload reads the keys of each enabled tenant without keys, and every key in Vault that is read is tested with two signatures. One reload costs at most 2 x (1 + the number of such tenants) signatures. A signer that was tested before is not used again for this: whether Vault still lets the key sign is part of the claim, and a key that cannot sign must not refuse another tenant's.
- **Mutations.** Each guard was broken by itself, the tests run, and the change taken back. Tests with no file named are unit tests of `attenuo-server`:

  | Mutation | Tests that fail |
  |---|---|
  | The tenants' signers have a limiter of their own | `one_limit_holds_for_every_signer_and_over_every_reload` and all but one of the other tests in `tenancy/signature_limit_tests.rs` |
  | A keys reload leaves the rate as it was | `a_keys_reload_changes_the_limit_for_every_tenant`, `a_limit_too_low_for_the_tenants_is_said_and_stops_nobody` |
  | A keys reload changes the rate before its checks | `a_keys_reload_changes_the_limit_for_every_tenant`, `a_default_tenant_with_a_key_file_leaves_the_limit_to_the_tenants` |
  | A file without `[issuer.vault]` takes the limit away | `a_default_tenant_with_a_key_file_leaves_the_limit_to_the_tenants` |
  | The signer for Google has a limiter of its own | `one_limiter_holds_over_a_move_to_google_and_back`, `the_audit_log_keeps_its_part_with_the_key_at_google`, `the_first_limit_comes_with_the_move_from_a_file` |
  | It signs its self-test as any token | `one_limiter_holds_over_a_move_to_google_and_back`, `the_audit_log_keeps_its_part_with_the_key_at_google` |
  | Its share has the name of the key at Google, not that of the default tenant | `the_audit_log_keeps_its_part_with_the_key_at_google` |
  | A keys reload takes no limit from `[issuer.gcp_kms]` | `one_limiter_holds_over_a_move_to_google_and_back`, `the_first_limit_comes_with_the_move_from_a_file` |
  | A start takes no limit from `[issuer.gcp_kms]` | `the_audit_log_keeps_its_part_with_the_key_at_google` |
  | A failed takeover keeps the new rate | `a_failed_takeover_puts_the_signature_limit_back` |
  | A changed rate fills the bucket | `a_changed_rate_hands_out_no_slots`, `no_change_of_the_rate_gives_a_burst_above_the_higher_one` and three more |
  | The default tenant's signer at Google Cloud KMS takes the share of another name | `one_limiter_holds_over_a_move_to_google_and_back` |
  | A raised limit gives tokens the slots of the larger reserve | `a_raised_limit_gives_tokens_within_a_second` and two more |
  | What a self-test owes is paid with half of what comes in | `a_raised_limit_gives_tokens_within_a_second` |
  | A bucket keeps more than a second of the limit in force | `a_changed_rate_hands_out_no_slots` and seven more |
  | The time before a change is counted at the new rate | `a_changed_rate_hands_out_no_slots` |
  | A change of the rate takes the tenants' credit away | `a_changed_rate_keeps_every_tenants_credit` |
  | Every signer in memory has a part | `a_share_ends_with_its_tenant`, `only_the_tenants_that_sign_now_count` and four more |
  | The parts do not follow a tenants reload | `a_share_ends_with_its_tenant`, `one_limit_holds_for_every_signer_and_over_every_reload` and one more |
  | The parts do not follow the default tenant's keys reload | `a_default_tenant_with_a_key_file_leaves_the_limit_to_the_tenants` |
  | A limit too low is not found, or not in the answer of the keys reload | `a_limit_too_low_for_the_tenants_is_said_and_stops_nobody` |
  | A tenant's signer being connected does not wait | `a_signer_being_connected_waits_and_leaves_the_audit_log_a_slot`, `a_limit_too_low_for_the_tenants_is_said_and_stops_nobody` |
  | It may take the last slot | `a_signer_being_connected_waits_and_leaves_the_audit_log_a_slot` |
  | It takes the slots of its self-test one by one | `signers_connected_together_share_the_time_there_is` and three more |
  | It waits for the bound of one signature, not for the time of the key's read | `the_read_of_a_tenants_key_waits_for_its_slots` |
  | The time of its signature runs while it waits | `the_wait_of_a_signer_being_connected_is_no_part_of_the_bound` |
  | What it takes is not taken off the tenant's own credit | `a_signer_being_connected_spends_its_tenants_credit` |
  | The platform's signer waits as a tenant's does | `a_keys_reload_passes_whatever_the_audit_log_asks_for`, `a_keys_reload_of_the_platform_signs_at_once_and_owes_its_slots`, `reloads_sent_one_after_another_leave_the_audit_log_its_slots` |
  | What it owes is not paid | `a_keys_reload_of_the_platform_signs_at_once_and_owes_its_slots` |
  | What it may owe comes back at the full rate | `reloads_sent_one_after_another_leave_the_audit_log_its_slots` |
  | The tenants without keys do not count in the warning | `a_tenant_without_its_keys_counts_in_the_warning` |
  | What the platform's signer may owe grows with the time in which nobody reloads | `no_more_than_one_self_test_is_owed_after_a_quiet_time` |
  | What the platform's signer owes outlives a limit that was taken away | `a_limit_set_anew_begins_with_nothing_owed` |
  | A failed takeover leaves the parts to the tenants it found | `a_failed_takeover_puts_back_who_shares_the_limit` |
  | The limit is named when it did not change, or is not in the answer or the record when it did | `a_keys_reload_changes_the_limit_for_every_tenant` |
  | What came in before a tenant goes is divided without it | `a_tenant_that_goes_leaves_the_others_no_part_of_its_time` |
  | `set_signing`, `share` or `set_rate` does not cut the credits to the new parts at once | `a_token_refused_at_sight_would_be_refused_anyway`, which holds the bucket against one that looks at every tenant each time; for `set_signing` also `only_the_tenants_that_sign_now_count` |
  | A refused token brings every tenant's credit up to date | `a_refused_token_does_not_look_at_every_tenant`, `a_token_refused_at_sight_would_be_refused_anyway` |
  | A token is refused from the sums without the tenant's own credit | `a_changed_rate_keeps_every_tenants_credit`, `a_token_refused_at_sight_would_be_refused_anyway` |
  | The same without what the tenant earned since, or with its own credit counted among the others' | `a_token_refused_at_sight_would_be_refused_anyway` |
  | A tenant that goes stays in the count, or its credit in the sum | `a_token_refused_at_sight_would_be_refused_anyway`; for the count also `a_tenant_that_goes_leaves_the_others_no_part_of_its_time` |
  | The time up to which credits were brought in is not kept | `a_token_refused_at_sight_would_be_refused_anyway` and four more |
  | The reads under the lock have no limit | `a_tenant_whose_files_hang_fails_alone_at_a_tenants_reload`, `a_guard_file_that_hangs_changes_nothing_and_frees_both_locks`, `a_tenants_directory_that_hangs_changes_nothing`, `a_tenants_policy_reload_whose_read_hangs_changes_nothing` |
  | The files of all tenants have no limit together | `the_files_of_all_the_tenants_have_a_limit_together` |
  | Tenants are read one at a time | `the_files_of_all_the_tenants_have_a_limit_together` |
  | Any number of tenants is read at once | `few_tenants_files_are_read_at_once`, `the_tenants_left_out_come_first_the_next_time` |
  | The time for all begins after the list of the directory | `the_list_of_the_directory_is_part_of_the_time_of_all` |
  | The time for all runs while a check does | `the_time_of_all_stands_still_while_files_are_checked` |
  | A check is inside the limit of its tenant's read | `a_check_that_takes_long_makes_no_tenant_late` |
  | Every reading begins with the first tenant by name | `the_tenants_left_out_come_first_the_next_time` |
  | A tenant that is late at a guard reload is not named | `a_tenant_whose_files_hang_does_not_hold_a_guard_reload` |
  | It is named in `stopped`, or `complete` is true with it | `a_tenant_whose_files_hang_does_not_hold_a_guard_reload` |
  | A tenant whose files changed since its tenants reload is named in `stopped` | `a_guard_reload_does_not_judge_files_that_changed` |
  | The fourth or the fifth read of a tenant's policy reload has no limit | `a_tenants_policy_reload_whose_read_hangs_changes_nothing` |
  | Each read of a tenant's policy reload has a limit, and all of them none together | `the_reads_of_a_tenants_policy_reload_have_a_limit_together` |
  | The time for all of them runs while the policies are checked | `the_reads_of_a_tenants_policy_reload_have_a_limit_together` |
  | The files a tenant's routes are built from have no limit | `a_request_to_a_tenant_whose_files_hang_is_answered` |
  | A build reads a SPIFFE state file, or its directory, from the disk again | `every_file_a_build_reads_is_the_checked_one` |
  | The files for the notifiers and sinks have no limit, or none together, or are read when nothing changed | `a_reconcile_does_not_wait_for_files_that_hang` |
  | A changed file does not start its notifier again | `a_changed_secret_file_starts_its_notifier_again` |
  | The keys of the confirmed names have no limit together | `the_keys_of_all_the_reused_names_have_a_limit_together` |
  | A tenant's policy reload does not record a late read | `a_tenants_policy_reload_whose_read_hangs_changes_nothing` |
  | The keys of a name served again have no limit, or a late read may not be tried again | `a_reused_names_key_that_hangs_holds_no_reload` |
  | The reads of tenants' files that have not ended have no bound | `unended_reads_of_all_the_tenants_files_are_bounded` |
  | A tenant's keys reloads, or its policy reloads, are not counted | `a_tenants_own_reloads_have_a_limit_that_only_its_admins_use_up`, `a_takeover_is_not_limited_by_a_tenants_reloads` |
  | Both have one count | `a_tenants_reloads_have_a_limit_of_their_own_by_route`, `a_tenants_own_reloads_have_a_limit_that_only_its_admins_use_up`, `a_takeover_is_not_limited_by_a_tenants_reloads` |
  | They are counted once their lock is free, the tenant's or the one of all tenants | `a_tenants_own_reloads_have_a_limit_that_only_its_admins_use_up` |
  | A takeover counts as a keys reload of each tenant | `a_takeover_is_not_limited_by_a_tenants_reloads` |
  | They are counted before the gate | `a_tenants_own_reloads_have_a_limit_that_only_its_admins_use_up` |
  | All tenants have one count | `a_tenants_reloads_have_a_limit_of_their_own_by_route`, `a_tenants_own_reloads_have_a_limit_that_only_its_admins_use_up` |
  | A refused reload is not in the metrics | `a_tenants_reloads_have_a_limit_of_their_own_by_route` |
  | The read of a tenant's keys reload has no limit | `a_tenant_keys_reload_ends_by_its_limit_when_its_read_hangs`, `a_takeover_is_not_held_by_a_keys_reload_whose_read_hangs`, `a_takeover_is_not_held_by_the_keys_reloads_of_an_earlier_term` and four more |
  | The read of the platform keys reload has no limit | `a_platform_keys_reload_ends_by_its_limit_when_its_read_hangs`, `a_takeover_is_not_held_by_the_keys_reloads_of_an_earlier_term` and one more |
  | What a late read gives is put in force, a tenant's or the platform chain's | `a_tenant_keys_reload_ends_by_its_limit_when_its_read_hangs`, `a_late_keys_reload_leaves_a_tenant_with_no_keys_without_any`; `a_platform_keys_reload_ends_by_its_limit_when_its_read_hangs` |
  | The reads of reloaded keys that have not ended have no bound, or a tenant's have that of one file | `unended_reads_of_tenants_keys_are_bounded_apart`, `key_reads_that_hang_refuse_only_the_same_tenants_keys_reload` and, for the platform chain's, `a_platform_keys_reload_ends_by_its_limit_when_its_read_hangs` |
  | They count with the reads of the tenant's files | `unended_reads_of_tenants_keys_are_bounded_apart`, `key_reads_that_hang_refuse_only_the_same_tenants_keys_reload` |
  | A tenant's late read is not counted | `a_tenant_keys_reload_ends_by_its_limit_when_its_read_hangs` |
  | The reads of a takeover, of the first keys, of the claims and of the names have no bound together | `unended_reads_of_tenants_keys_are_bounded_apart`, `key_reads_that_tenants_admins_left_hanging_refuse_no_takeover`, `first_key_reads_that_hang_are_bounded_and_refuse_no_takeover`, `a_takeover_reads_the_keys_that_hung_before_last`, `a_reused_names_key_that_hangs_holds_no_reload` |
  | One tenant's have that of one file | `unended_reads_of_tenants_keys_are_bounded_apart`, `key_reads_that_tenants_admins_left_hanging_refuse_no_takeover`, `first_key_reads_that_hang_are_bounded_and_refuse_no_takeover`, `a_reused_names_key_that_hangs_holds_no_reload` and two more |
  | The claims count with the reads of a takeover | `key_reads_that_tenants_admins_left_hanging_refuse_no_takeover` |
  | They count with the reads of a tenant's own keys reload | `key_reads_that_tenants_admins_left_hanging_refuse_no_takeover` |
  | The first keys count with the reads of a takeover | `first_key_reads_that_hang_are_bounded_and_refuse_no_takeover` |
  | The keys of names count with nothing, or with the reads of a takeover | `a_reused_names_key_that_hangs_holds_no_reload`, `the_keys_of_all_the_reused_names_have_a_limit_together` |
  | The tenants whose reads hang are not read last | `a_takeover_reads_the_keys_that_hung_before_last` |
  | A read that was not run is not counted as late | `key_reads_that_tenants_admins_left_hanging_refuse_no_takeover`, `first_key_reads_that_hang_are_bounded_and_refuse_no_takeover`, `a_takeover_reads_the_keys_that_hung_before_last` |
  | A claim that was not read is taken as none | `key_reads_that_tenants_admins_left_hanging_refuse_no_takeover` |
  | The failed build of a tenant past the bound of its four reads does not say what clears it | `the_log_says_why_a_tenant_whose_reads_never_ended_is_not_built`, `unended_reads_for_the_routes_of_one_tenant_are_few` |
  | The reads for the routes of a tenant count with those of a tenant whose name begins with its own | `unended_reads_of_a_longer_name_refuse_none_of_a_shorter_one` |
  | The reads for one tenant's routes have no bound over the tenants reloads | `unended_reads_for_the_routes_of_one_tenant_are_few`, `a_tenant_whose_files_hang_takes_no_route_from_another_over_many_reloads` |
  | The reads for all the tenants' routes have no bound together | `unended_reads_for_the_routes_of_all_the_tenants_are_bounded` |
  | A read on a thread of its own is marked as ended after its result is sent, or not when it panics | `reads_that_ended_refuse_none_after_them` |
  | A tenant's keys reload, a tenant's policy reload, the tenants reload or the guard reload does not ask for its term before it reads (four mutations) | `a_takeover_waits_for_one_reload_of_a_line_of_them` |
  | The operators reload or the platform keys reload does not ask for its term before it reads (two) | `a_platform_reload_whose_term_ended_in_line_reads_nothing`, `every_reload_under_a_lock_of_the_tenants_asks_for_its_term_first` |
  | A reload that finds its term over does not say that the node found a rollback | `a_tenant_with_no_keys_is_held_until_its_chain_is_judged_under_them` |
  | The platform chain's key has no limit where the rollback check reads it, where it reads it again, where a takeover reads it, or where a takeover makes it (four) | `a_platform_key_that_hangs_holds_neither_a_takeover_nor_the_rollback_check` |
  | A tenant whose read or check panics is left out of the result | `a_tenant_whose_read_or_check_panics_is_refused` |
  | A tenant that was cut off is not the first of the next reading | `a_tenant_that_was_cut_off_comes_first_the_next_time` |
  | A SPIFFE state file that is not used is set aside with no limit | `a_stale_state_file_that_hangs_holds_no_build` |
  | One name's keys may use all of the time of the confirmed names | `one_names_keys_that_hang_leave_time_for_the_other_names` |
  | A late read of the platform chain's key is counted as a tenant's | `a_platform_keys_reload_ends_by_its_limit_when_its_read_hangs` |
  | A keys reload is counted after its body is parsed | `a_reload_with_a_body_that_is_refused_is_counted` |

### PR 3. Delegated token keys. Security review.

- **Scope.** Key made with `ring`, certified by the KMS key under the reserved context `attenuo-delegation-v1`, recorded in the audit log and published at `/.well-known/attenuo-key-certificates.json`; a store table of listed keys (both stores, a schema version, a conformance case); the JWKS built from it; publish-ahead and retire-after timers; takeover makes a new key. Built against Vault and an in-memory signer; reachable only with `token_signing = "delegated"`, which no section accepts before PR 4 publishes the key of the audit log.
- **Tests.** Tokens signed by the delegated key verify through the JWKS alone (both SDKs' tests, `attenuo audit verify` unaffected); the next key is listed `jwks_publish_ahead_seconds` before it signs; a key leaves the JWKS only after `not_after` plus the longest token lifetime; a restart and a takeover keep listing the old keys; the private key never appears in any output; a certification that does not verify is refused and nothing is published.
- **Mutations.** Standard 8; sign with the next key before its publish time; drop a key from the JWKS at `not_after`; skip the certification check.
- **Must not break.** Direct signing for Vault.
- **Three steps.** 3a, the keys, their certificates and the issuer with two keys, in `attenuo-token`. 3b, the store table. 3c, the server: making, publishing, rotating and withdrawing keys, takeover, the JWKS, the certificate list and the audit record.
- **As built (3a).** `crates/attenuo-token/src/delegation.rs`. Library code only: no store holds a delegated key, no server makes one and no setting turns it on, so nothing here can be reached from a running server. The decisions are in the [amendment of ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md#amendment-the-delegated-key-as-built). Choices, and what 3b and 3c have to know:
  1. **Two sets of keys.** `Issuer::trusted_public_keys` keeps its meaning, the keys of the audit chain, so a caller that was not changed cannot publish or trust a delegated key as an audit key. `Issuer::token_public_keys(now)` and `Issuer::verifier` are the token set. 3c has to build the JWKS from the first of these two, and the checkpoint keys from `trusted_public_keys`. Until then a JWKS would list the authority and no token would verify with it, which fails closed.
  2. **No key is in both sets by a mistake of the caller.** A delegated key is refused as a retired key, also after it was withdrawn, and a retired key or the authority as a delegated one, whichever comes first. This holds for one `Issuer`. A new one, as a reload or a restart makes it, knows only what it is given, so 3c has to check `previous_key_paths` against the rows of the store, the withdrawn ones included.
  3. **The tenant** of a certificate is compared with the one the caller names in `use_delegated_key` and `trust_delegated_key`, since an `Issuer` does not know its tenant.
  4. **Times.** A certificate has whole seconds, and `certify` cuts off a fraction. The key signs at `not_before` and not at `not_after`; it verifies before `verify_until` and not at it. The verifier compares with the `now` of each call. A server that keeps verified tokens does not ask the verifier again, so 3c must not serve a kept token past the `verify_until` of its keys. A token whose key is past its time is refused with `UnknownKeyId` and not `Expired`, though it has expired too: 3c decides which code the client sees, and must not let the ways that take an expired token accept one whose key is past its time.
  5. **`verify_until` is signed.** The authority signs it with the certificate, so a changed row or a certificate that was published cannot make a key trusted for longer. 3c has to add the longest lifetime of a token and of an approval to `not_after`, whichever is longer. A token or an approval that would live longer gets a shorter lifetime. `expires_at` of `IssuedToken` and `IssuedApproval` says which, and 3c has to use that one in the answer and in the cache of approval tokens, whose entries are kept by the `kid` of the issuer key today and need `token_key_id`. A second certificate with another `verify_until` for a key that is trusted already is refused; one with other times to sign is not, so a `kid` may have more than one certificate.
  6. **An issuer is made for one way to sign.** `Issuer::with_delegated_tokens` makes one that signs with delegated keys only. Until it has a key it signs nothing, and `use_delegated_key` is refused by any other issuer, so a rebuild that forgets a step cannot fall back to signing tokens with the authority. An issuer that signs with the issuer key may still trust delegated keys, which a change back needs. An issuer keeps every key it was given, so 3c makes a new one from the rows still in force at each change of keys, as a keys reload does.
  7. **Approvals.** `issue_approval` has no time to hold a delegated key to, so it is refused by such an issuer. 3c calls `issue_approval_at`.
  8. **A signature outside the time**, or while there is no key, is `TokenError::Signer` of the kind `Unavailable` and the backend `delegated`, which the server answers with `503 signer_unavailable` as it is.
  9. **Withdrawing.** Withdrawing the key that signs leaves the issuer without one, and a withdrawn key is not trusted again by the same issuer. A token of one key can be exchanged for one of another, so after a leak 3c has to withdraw all of them. The store keeps the mark, and 3c must leave out the rows that have it.
  10. **A change from direct to delegated signing** with the same key service key refuses the direct tokens still in use, since the authority leaves the token set. PR 4 adds the overlap to the issuer: the authority stays trusted for tokens until a time the server gives, the end of its last period of direct signing in the key history of PR 4 plus the longest token or approval lifetime, and only when that history has such a period. The time is kept in the store, so a restart does not make it longer. With AWS the case cannot arise.
  11. **A retired authority** in `previous_key_paths` is trusted for tokens too, because that setting serves both sets. The audit-only list of PR 4 (`previous_audit_key_paths`) is where a delegated deployment puts it; `token_signing = "delegated"` is not accepted by a backend before that setting exists.
  12. **The private key.** The 32 random bytes are wiped as soon as the key is made, and `ring`'s form of them is overwritten when it is dropped. Copies that `ring` leaves on the stack are not. `jsonwebtoken` never gets the key. Since 2026-12-25 `aws-lc-rs` holds the key, and overwrites it itself when it is dropped ([ADR-0048](../decisions/0048-post-quantum-cryptography.md#the-rest-of-step-q2-2026-12-25)), so the code and the test for it are gone.
  13. **Size.** The statement is 263 bytes with the names of a small deployment and 351 with the longest tenant and node name of letters (`tests/signing_input_sizes.rs`), so it is over the 256 bytes of PR 1.
  14. The certificate is checked again before `certify` returns it. No test fails without that check: for an external signer the check of every signature comes first, and a file key does not sign wrongly.
  15. **For 3c, besides.** `use_delegated_key` refuses a key outside its times, so a swap that comes early fails and the old key goes on. A certificate of an earlier authority must be refused when its times go past the change of the authority by more than one key lifetime. `certify` waits as long as the signer does, so it belongs on a thread of its own. The published list of certificates names its format, as the other published documents do. The JWKS must be filtered by the time of each request (`token_public_keys(now)`), since whoever verifies with it does not see `verify_until`. A token broker is one of those: the delegated key signs the statement about a user too ([ADR-0046](../decisions/0046-per-user-upstream-credentials.md#3-the-exchange)). `not_before` lies a little before the first use of a key and the swap before the `not_after` of the old one, so that a request that took its time before the swap still gets a token. A withdrawal has no signed form: whoever can write the store can undo it until the key's `verify_until`, which belongs into the threat model with 3b.
  16. Each mutation was applied, the tests run, and the change reverted. The tests are the unit tests of `delegation.rs`, and `delegation_contexts_are_reserved` in `detached.rs`:

      | Mutation | Tests that fail |
      |---|---|
      | The certificate is signed in the token class | `a_certificate_is_an_audit_signature_of_the_authority` |
      | The certificate's signature is not checked | `a_changed_member_is_refused`, `a_signature_of_another_context_certifies_nothing` and two more |
      | `kid` is not compared with the key, or `certified_by` with the authority | `a_changed_member_is_refused` |
      | A weak key is taken from `x` | `weak_keys_are_refused_on_both_sides` |
      | `iss`, `tenant` or `verify_until` is left out of the statement | `the_statement_is_pinned`, `a_changed_member_is_refused` |
      | The context is not in the statement | `the_statement_is_pinned`, `a_signature_of_another_context_certifies_nothing` |
      | A caller may use a context that starts with `attenuo-delegation-` | `delegation_contexts_are_reserved` |
      | An unknown member of a certificate is accepted | `the_json_of_a_certificate_is_strict` |
      | A certificate for another issuer, tenant or key is accepted | `a_certificate_for_something_else_is_refused` |
      | An earlier authority need not be named | `an_earlier_authority_must_be_named`, `a_certificate_for_something_else_is_refused` |
      | The key signs before `not_before`, or at `not_after` | `the_key_signs_within_its_time_only` |
      | An approval is signed without a time | `an_approval_needs_the_time_with_a_delegated_key` |
      | The verifier trusts a key at or past `verify_until` | `a_key_verifies_until_its_time` and two more |
      | The key of `ou_sig` is not held to `verify_until` | `a_rotation_keeps_the_tokens_of_the_old_key` |
      | The token set ignores `verify_until` | `a_key_verifies_until_its_time` and one more |
      | The authority stays in the token set | `neither_key_signs_what_is_the_others`, `the_authority_and_the_delegated_key_are_in_different_sets` and five more |
      | A delegated key joins the audit set | `neither_key_signs_what_is_the_others`, `the_authority_and_the_delegated_key_are_in_different_sets` and two more |
      | A delegated key is accepted as a retired one, or the reverse | `a_delegated_key_is_never_a_retired_one` |
      | `ou_sig`, or the token, is signed by the authority in delegated mode | `the_external_signer_is_asked_for_no_token` and five or more |
      | The old key is dropped at a rotation | `a_rotation_keeps_the_tokens_of_the_old_key`, `a_withdrawn_key_is_gone_at_once` |
      | The authority signs before there is a delegated key | `without_a_key_nothing_is_signed` and twenty more |
      | The authority signs after the delegated key was withdrawn | `a_withdrawn_key_is_gone_at_once` and one more |
      | An issuer that signs with the issuer key takes a delegated one | `a_certificate_for_something_else_is_refused` |
      | A key is put in use outside its times | `a_certificate_for_something_else_is_refused` |
      | A second certificate gives a trusted key another time | `a_certificate_for_something_else_is_refused` |
      | A withdrawn key is trusted or certified again, or taken as a retired key | `a_withdrawn_key_does_not_come_back` |
      | A delegated key certifies another one | `a_delegated_key_certifies_nothing` |
      | An earlier authority is accepted as a delegated key | `an_earlier_authority_must_be_named` |
      | A root, an exchange or an approval outlives the key that signs it | `a_lifetime_ends_with_the_key`, `an_exchange_ends_with_the_key` |
      | Without a `kid` a key past its time is tried too | `a_key_past_its_time_is_not_tried` |
      | A dropped key is not overwritten | `a_dropped_key_is_overwritten` |
- **As built (3b).** The table `delegated_keys` on SQLite and Postgres (schema version 23, one new table, no other table read or changed) and the trait `DelegatedKeysIn` for the memory, SQLite and Postgres lease stores, in `attenuo-audit`: `src/delegated_keys.rs`, `src/sqlite/delegated_keys.rs`, `src/postgres/delegated_keys.rs`, and the two `migrations.rs`. No server reads or writes the table: no server makes a delegated key yet. No decision of ADR-0041 changed. Choices, and what 3c has to know:
  1. **The number of the schema** is one constant, `DELEGATED_KEYS_SCHEMA`, which the versions of both stores, both lists of migrations and the start-up checks use. The names `v23_delegated_keys` and `V23`, the versions listed in `tenant_tables_at` and the documents say it too.
  2. **A row is not trusted.** `DelegatedKeyRow::check` runs before every insert and after every read. It holds the row to the forms of the schema and to its own certificate, which must read strictly and name the same tenant, key, node, authority and times. It does not check the signature: the store has no key of the authority, and a row it accepts may be forged. 3c must pass every certificate to `Issuer::trust_delegated_key` or `KeyCertificate::verify`.
  3. **One bad row fails the read** of all the rows in force, so that a server does not go on with a part of its keys without a sign of it. 3c decides what a start does then. The withdrawal does not read the certificates, so a bad row does not stop it. No row can be deleted, so a bad one stays, and it stops the read until its `verify_until` or a withdrawal.
  4. **A withdrawal marks what is there.** A key whose row is inserted later is in force. 3c has to stop making keys, withdraw, and then make the next key. It has to do this on the leader; both writes are fenced by the leader epoch on Postgres. A withdrawal also marks a key that ended less than an hour before, since the clock of another node may be behind. An error may come after the commit, and a second call names only the keys it marks itself, so 3c first reads the rows in force one hour before the time of the withdrawal, which are those the call will mark, and its audit record names them and what the call answers. When that read fails, on a bad row for example, the withdrawal goes on all the same, and the record says that the read failed.
  5. **The rows in force** include a key whose `not_before` is still ahead, which 3c publishes ahead of its use.
  6. **`node`** takes 1 to 97 printable ASCII characters without a space, so the name of a node or its full id. `kid` and `certified_by` take 1 to 64 of `A-Z a-z 0-9 - _`. The certificate must be a JSON object in the schema of both stores; that it is a certificate, and the one of the row, is checked in Rust only.
  7. **The platform has no rows.** It signs no tokens. The schema and the check refuse its name.
  8. **An insert through the trait refuses a row that is withdrawn already.** The schema takes one, since the import of a store has to write it.
  9. **The time of a withdrawal is not held to be after `created_at`.** A clock that was set back must not stop a withdrawal.
  10. **What the table does not say: when the authority last signed tokens directly.** 3a item 10 needs that for the overlap at a change to delegated signing. The earliest certificate of an authority does not give it: a deployment may change back and forth, and a row may be written before the change and the change then fail. It belongs to the key history of PR 4, which has to say for each key from when to when it signed tokens. No backend takes `token_signing = "delegated"` before PR 4, so the overlap is built there.
  11. **Rows are kept**, since the audit record of a key names only a digest of its certificate. A tenant whose key is replaced every hour adds about one row an hour, of less than 1 KB, so many tenants that sign this way make many rows. Nothing prunes them, and no role of Postgres may delete them. 3c calculated how many and decided which may go ([ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md#amendment-the-delegated-key-in-the-server), item 20); the prune is not built.
  12. **SQLite's insert asks first** whether the `kid` is there. The trigger that refuses a second insert of a row, which `INSERT OR REPLACE` needs, runs before `ON CONFLICT` would.
  13. **`attenuo store import`** copies the rows, all of them, and refuses a file with a row that does not check (`bad_value`) before it writes anything. It also refuses a target that holds rows.
  14. **`READER_VERSION` is not changed.** It is the format of the audit records, and the table changes none. `compatible_from` is 23 on Postgres, because the start-up check of an older build refuses a login with grants on a table it does not know.
  15. **`attenuo tenant import` copies no row of this table.** To copy them would be wrong, because the certificates name the tenant `default` and the issuer of the old store, and to leave them behind without a word would lose the certificates that the imported audit records name. What it does with such a source was decided in 3c, second part, item 13. A tenant of a Postgres store that holds rows of this table is refused as a target already.
  16. **The removal of a tenant.** Section 6 of [ADR-0043](../decisions/0043-removing-a-tenants-data.md) lists the tables a removal empties and the ones it keeps, and did not name this one. The certificates belong with the audit log that names them. Decided in 3c, second part, item 14: the table is kept.
  17. Each mutation was applied, the tests run, and the change reverted. Tests with no file named are cases of the conformance suite (`tests/conformance/cases/delegated_keys.rs`), which run on each store; a mutation of a store's code was made in each store that has it.

      | Mutation | Tests that fail |
      |---|---|
      | `check` leaves out a form of a column, an order of the times, the size of the certificate, or a time that cannot be stored (11 mutations) | `a_row_of_the_stored_form_passes_and_each_column_is_checked` (unit) |
      | `check` does not compare one member of the certificate with its column (7) | the same |
      | A certificate with an unknown member, one given twice, or written as an array is read | the same |
      | The platform may have a row | `the_platform_has_no_delegated_keys` (unit) |
      | A row is inserted without its check, or withdrawn already | `insert_and_read_back` |
      | A row is read without its check | `a_row_that_does_not_check_is_a_store_error` |
      | A second insert answers `true`, or changes the row | `insert_and_read_back`, `a_withdrawal_takes_every_row_in_force_once` |
      | A `kid` of another tenant stops an insert | `each_tenant_keeps_its_rows` |
      | A row past `verify_until`, or just at it, is in force | `the_rows_in_force_by_time_and_in_order` |
      | A withdrawn row is in force | `a_withdrawal_takes_every_row_in_force_once` |
      | The rows in force come in no order, by `kid` only, or on Postgres by the collation of the database (seen with a linguistic one; one that sorts by bytes gives the same order) | `the_rows_in_force_by_time_and_in_order` |
      | A withdrawal marks a row that ended an hour before, leaves out one that ended since, marks one withdrawn before, or answers in another order | `a_withdrawal_takes_every_row_in_force_once` |
      | A statement does not name the tenant | `each_tenant_keeps_its_rows` (memory, SQLite); on Postgres row-level security still holds, and the scan of the sources fails: `every_postgres_statement_on_a_lease_store_table_names_the_tenant` (`tests/tenant_sql.rs`), as its twin for SQLite does |
      | SQLite: the writes are committed without `synchronous=FULL` | `an_insert_and_a_withdrawal_are_synced` (unit) |
      | SQLite: a failed withdrawal is committed | `a_withdrawal_is_all_or_nothing` (unit) |
      | Postgres: a transaction does not set `synchronous_commit`; the rows are withdrawn one transaction at a time | `the_writes_are_durable_and_whole` (`tests/postgres/delegated_keys.rs`) |
      | Postgres: the writes are not fenced | `a_node_that_was_replaced_writes_nothing` (the same file), `every_write_and_enforcement_read_is_fenced` (`tests/postgres/cluster.rs`) |
      | A check of a column or of two times is taken out of the schema (SQLite 60, Postgres 14) | `every_check_of_a_row_holds` (`tests/delegated_keys.rs` and `tests/postgres/delegated_keys.rs`) |
      | Postgres: the guard does not cast a time, or takes a certificate that is no JSON, or no object (4) | the same, and for `withdrawn_at` `a_row_is_kept_but_for_its_withdrawal` |
      | One of the ten columns that never change may change (10 on each store) | `a_row_is_kept_but_for_its_withdrawal` (both files) |
      | `withdrawn_at` goes back to null, or changes to another time | the same |
      | A delete, a truncate (Postgres), or a second insert (SQLite) passes the triggers | the same |
      | The guard does not run on an insert, an update or a delete (3, Postgres) | the same, `every_check_of_a_row_holds` |
      | The index is missing, or is on `tenant` only | `the_rows_in_force_are_read_by_the_index`; `the_migration_adds_one_table_and_rewrites_none` (Postgres) |
      | The runtime role gets `DELETE`, `TRUNCATE` or `UPDATE` of every column, or does not get what it needs; the prune role gets the table (6) | `the_runtime_role_inserts_and_withdraws_only`, `a_runtime_login_has_what_the_store_needs_and_no_more` |
      | The start-up check of the login takes a privilege too many for granted, or a granted one for one too many (4) | `a_runtime_login_has_what_the_store_needs_and_no_more` |
      | Row-level security is not enabled, or not forced | `raw_sql_as_the_runtime_role_stays_in_its_tenant` and thirteen more (the start-up check refuses the schema) |
      | The guard is not compared with the migration's at start | `a_replaced_guard_function_is_refused_at_open`, `the_delegated_keys_migration_covers_its_table_and_nothing_more` (unit) |
      | The triggers are not in the list of the start-up check | the unit test above, and every test that opens a store |
      | A build of version 22 runs on the new schema | the unit test above, `the_migration_adds_one_table_and_rewrites_none` |
      | The import does not know the table | `a_pruned_store_round_trips`, `another_tenant_keeps_its_rows_and_its_tenant` and most tests there that import a file (`tests/postgres`) |
      | The import copies a row that does not check | `a_source_this_build_cannot_read_is_refused` |
      | The import takes a target that holds rows of the table for empty | `a_target_that_is_not_empty_is_refused` |
      | The undo that makes a file of an older version for the tests leaves the table | `the_undo_of_migration_21_gives_the_schema_of_version_20` and most tests of that file (`tests/migrations.rs`) |
      | A compaction loses the rows and does not compare the table | `a_compaction_and_a_backup_carry_the_delegated_token_keys` (`tests/compact.rs`) |
      | The step makes no table | `the_delegated_keys_migration_keeps_every_row_and_adds_an_empty_table` and `migration_22_keeps_sign_ins_and_sessions_and_adds_empty_account_tables` (SQLite), `the_migration_adds_one_table_and_rewrites_none` and `migration_22_adds_the_accounts_and_groups` (Postgres) |

      One thing can be changed with no test failing, the `typeof` of the two times on SQLite: the check of the date refuses a blob too, and the check is kept as schema 21 writes it. The fence and the durability are not code of this step: every write transaction of the store starts with them, and the mutations were made there.

- **As built (3c, first part).** 3c is too large to read as one change, so it is two. The first part makes, publishes and replaces the keys of the `default` tenant on a SQLite store, with the caches, the configuration, the status and the documents. The code is in `crates/attenuo-server/src/delegated_keys/` (`manager.rs`, `schedule.rs`), the lists in `issuer_keys.rs` and `routes/wellknown.rs`, the setting in `config/token_signing.rs`. No setting turns it on: every section refuses `token_signing = "delegated"`. The tests reach it through a constructor of its own, `AppState::from_config_with_delegated_keys_for_tests`, which refuses tenancy. The decisions are in the [amendment of ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md#amendment-the-delegated-key-in-the-server). The second part is described after this one. Where it changed a choice of the first, the item here says so. Choices:
  1. **One manager for one tenant.** `Manager` takes the tenant's handles on the stores, its keys and a clock. It knows no other tenant and no configuration, so another tenant is one more manager. `Keeper` runs it on a thread of its own, looks at the clock every second, and ends with the server's state.
  2. **What a restart finds between two steps.** Each line is a test that breaks there and starts again on the same stores.

      | The server ends after | What the next start finds |
      |---|---|
      | the key is made | nothing |
      | it is certified | a line in the log of the key service |
      | it is recorded | a record of a key that has no row, was never listed and signed nothing |
      | the row is stored | a row in force: the key is listed until its `verify_until`, and nobody can sign with it |
      | it is listed | the same |
      | it signed | the same, and its tokens verify to their end |

  3. **The authority is asked with no lock held.** The steps after that hold the lock of the manager's state, which a keys reload and a withdrawal hold too (second part, item 1), and are left out when one of these came between, or when the server ends. Then the certificate is thrown away.
  4. **Every change of keys builds a new issuer** from the authority, the retired keys and the certificates in force, and puts it in force through `Leadership::change_memory`, as a reload does. The generation of the keys goes up, so kept tokens are verified again.
  5. **Times.** 30 s between `not_before` and the first use, 30 s between the last use and `not_after`; the next key is asked for twice `jwks_publish_ahead_seconds` before its first use. Two keys are made at least 10 s apart, so that a clock that jumps to and fro does not ask the key service every second. The pauses after a failure go by the time since the start and not by the clock.
  6. **`verify_until`** is `not_after` plus the longest of `[issuer] max_ttl_seconds` (or the default lifetime) and `[approvals] ttl_seconds`. A longer one in the configuration holds from the next start on; the issuer cuts what an older key signs.
  7. **Kept tokens.** `VerifiedToken::trusted_until` is the earliest end of the keys behind a token. The cache of verified tokens does not serve one past it. Approval tokens are kept by `token_key_id` and the end that `IssuedApproval` says. When that end is before the approval's, the answer names it, `approval_token_expires_at`.
  8. **The ways that take an expired token** are one, `POST /admin/policies/simulate`. It refuses a token of a key past its time.
  9. **`node` is `single`** in the certificates of the only node of a store. They are public, so it is not the name of the host.
  10. **The audit public key is published nowhere** while delegated keys sign: the JWKS is for tokens and does not have the authority. PR 4 publishes it at `/.well-known/attenuo-audit-keys.json`, before a section accepts the setting.
  11. **Every start adds a key** to the JWKS, for about the lifetime of a key and of a token. The second part bounds the list (item 9 there).
  12. **`/readyz`** has `checks.delegated_key`, which does not change `ready`, as the other checks of the signer. The metrics are `delegated_keys_listed`, `delegated_key_not_after_timestamp_seconds` (a time and not the seconds left, as the one of the TLS certificate, so that a stopped server does not show an old number of seconds) and `delegated_key_failures_total{step}`. `attenuo health` prints the checks of `/readyz` as they are.
  13. **The takeover** needed three things here: the name of the node and its epoch in place of `single` and none, the rows read again on the new leader, and the scope of the term for the thread's writes. The second part has them.
  14. **The key history of PR 4** replaces `Manager::changed_at`, which reads from all rows since when the authority is in use.
  15. Each mutation was applied, the tests run, and the change reverted. The tests are those of `delegated_keys/manager_tests.rs` and `schedule.rs` unless a file is named; "(HTTP)" are those of `tests/delegated_keys.rs`:

      | Mutation | Tests that fail |
      |---|---|
      | The next key signs as soon as its `not_before` allows, before its publish time is over | `the_next_key_is_listed_before_it_signs_and_the_old_one_after` and two more |
      | A key leaves the JWKS at `not_after` | the same and four more |
      | The signature of a certificate is not checked | `a_changed_member_is_refused` and three more (`attenuo-token`) |
      | A start trusts a row whose certificate does not verify | `a_row_the_issuer_key_did_not_sign_is_not_trusted` |
      | A published key has one more member | `what_is_shown_of_a_key_is_its_certificate_and_nothing_else`, `a_token_verifies_with_the_published_keys_and_their_certificates` (HTTP) |
      | No record is written; a record that fails is ignored; the row comes before the record | `a_key_without_a_record_is_not_stored_nor_published` |
      | A row that fails is ignored | `a_key_without_a_row_is_not_published` |
      | A certificate for another tenant is asked for | 22 tests |
      | A changed authority is not noticed | `a_certificate_of_an_issuer_key_that_was_replaced_meanwhile_is_not_used` |
      | A key is recorded after the server ended | `nothing_is_written_once_the_server_ends` |
      | A key is used to its `not_after`, or from its `not_before` | `the_times_fit_for_every_setting` and one or two more |
      | The next key is asked for half a lead time before the change | `over_many_changes_a_verifier_with_an_old_list_never_refuses_a_token` and sixteen more |
      | A late key is used at a time that has passed | `a_late_key_is_due_until_it_is_there` |
      | Two keys may be made one after the other | `a_clock_that_keeps_jumping_makes_few_keys` |
      | The pause does not grow, or has no end | `a_failed_try_is_made_again_after_longer_and_longer` |
      | A step that panicked is made again every second | `a_step_that_panicked_waits_like_one_that_failed` |
      | The first key is not made at the start, or the start goes on without it | `a_key_without_a_record_is_not_stored_nor_published` and two more |
      | Older keys are dropped when a new one is made | 14 tests |
      | Rows that cannot be read count as none | `a_table_that_cannot_be_read_signs_and_trusts_nothing` |
      | A start does not take up the rows | `a_restart_lists_the_keys_before_it_and_signs_with_its_own` and five more |
      | The retired keys are not checked against the rows, or not against the withdrawn ones | `a_delegated_key_among_the_retired_keys_refuses_the_start` |
      | A retired authority certifies with no end, or a second too long; the change is taken from the rows in force, or is now | `a_retired_authority_certifies_nothing_long_after_the_change` |
      | A row that only says it is of the authority sets the time of the change | the same |
      | The certificates of a retired authority are left out | `the_keys_of_a_retired_authority_are_trusted_while_it_is_listed` |
      | A time of the change that is not known counts as none | `a_damaged_row_of_the_past_leaves_out_the_retired_authority_only` |
      | The status does not look at the time | `without_the_authority_the_key_signs_until_its_end_and_no_longer` |
      | `/readyz` does not show the check | `a_vault_that_stays_away_ends_the_signing_and_nothing_else` (HTTP) and two more |
      | `verify_until` counts the tokens and not the approvals; the JWKS has no `Cache-Control` | `a_token_verifies_with_the_published_keys_and_their_certificates` (HTTP) |
      | The issuer is not made for delegated keys | five of six (HTTP) |
      | Tenancy is let through | `delegated_keys_are_refused_with_tenancy` (`state.rs`) |
      | A section accepts the setting | `no_section_takes_delegated_yet` (`config/token_signing.rs`) |
      | A kept token is served past the end of its key | `a_kept_token_ends_with_the_key_that_signed_it` and one more (`authz/tests.rs`) |
      | A kept approval token goes by the issuer key | `a_kept_token_is_the_one_of_the_token_key_in_use` (`approval_tokens.rs`) |
      | The end of a shorter approval token is not told | `a_token_that_ends_before_its_approval_says_when` (`routes/approvals.rs`) |
      | An expired token of a key past its time is taken | `an_expired_token_of_a_key_past_its_time_is_refused` (`routes/policies.rs`) |
      | The list of certificates keeps a key past its time; the JWKS may be kept for the whole lead time, or past the end of a key in it | `delegated_keys_are_listed_and_certified_until_their_time` (`issuer_keys.rs`) |

- **As built (3c, second part).** The takeover and Postgres, the keys reload, the withdrawal of all keys, the change back to direct signing, `attenuo tenant import`, a retired tenant, the bound on what restarts add, the CLI and both SDKs. The decisions are items 11 to 24 of the [amendment of ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md#amendment-the-delegated-key-in-the-server). No migration and no change of the schema. Still no setting turns it on, and tenancy with delegated keys is refused as before. Tests on Postgres start a server through `AppState::from_config_on_postgres_with_delegated_keys_for_tests`. That constructor and its twin for SQLite are in no build without the feature `testing`. Choices, and what later steps have to know:
  1. **One lock.** Everything that changes the keys holds the lock of the manager's state: a new key from its audit record to its place in the list, a keys reload while it puts its keys in force (`Adopting`), a withdrawal, the end of a term. A second lock lets only one step of the thread or of a request ask for a key at a time. A key is certified with that second lock only, so a slow key service does not hold up a reload or a withdrawal there. **A keys reload does hold the first lock while it asks the key service**, on a leader on Postgres: for the signature of the digests in force, for one of each issuer key it drops, and for one more when the record fails and the digests are written alone. Each is at most `SIGNING_BUDGET` (2.5 s), and a record that is appended at the bound of unsigned ones waits as long once, on SQLite too. That bounds how long a withdrawal waits for a reload that came first. The waits stay under the lock on purpose. The audit signer is held from before the plan of the trusted keys to the swap, and a record written under the manager's lock may wait for that signer, so a reload that took the signer first and this lock after it could wait for a withdrawal that waits for the reload. And a reload whose keys are refused after its record was written would leave a record of something that did not happen. A reload, a withdrawal and the end of a term each count up `changes`; a key that was asked for before is not used after.
  2. **A new leader** begins with no delegated key: before it puts anything of the new term in force, its takeover drops the keys it may have from a term of before (`Keeper::begin_term`). It does so before the state is kept that a refused takeover puts back, so that does not bring them back either. It reads the rows and makes its key after its promotion is recorded, in `take_token_keys` (`takeover.rs`). It waits for that at most 10 s and at most half of the time the takeover has left, so 2.5 s when the reads before it took the 55 s they may take, and then serves; the thread goes on with what is missing. `/readyz` has `checks.delegated_key` until the rows are read, with direct signing too (`Manager::status`). The keys reload of the takeover puts the keys of the files in force without a delegated key, because the old leader may still store one until the new epoch is promoted.
  3. **The name of a node** in its certificates is `leader-<epoch>`. The row has the epoch too. The configured name of a node would be public with the certificate, and the epoch is what an operator finds in the audit log.
  4. **What a takeover finds** when the old leader ends between two steps. A line names the test that ends a leader there. The store refuses the old leader's writes from the new epoch on.

      | The old leader ends after | What the new leader finds |
      |---|---|
      | it asked for a certificate | nothing in the store; a line in the log of the key service |
      | the record of the key | a record of a key that has no row, was never listed and signed nothing (`a_leader_that_ends_before_the_row_of_a_key_leaves_a_record_only`) |
      | the row, also when its commit ends after the lease of the old leader | a row in force: the key is listed until its `verify_until`, and nobody can sign with it (`a_leader_that_ends_after_the_row_of_a_key_never_uses_it`) |
      | the key was listed, or signed | the same, and its tokens verify on the new leader (`a_new_leader_lists_the_keys_of_the_old_one_and_signs_with_its_own`) |
      | the memory was cleared by a withdrawal, and the store did not take it | the rows, all in force. The old leader answered `503`, and its log says to ask again; it does not take the withdrawal into a later term |
      | the store took a withdrawal, before its record | no key in force. The rows say when they were withdrawn; there is no audit record that says who asked |

  5. **An old leader** clears its keys at the next look of its thread, which is every second, or once the signature it waits for has come or failed; its lease ended before by its own clock, so it signs nothing in between. With direct signing the thread runs for this too, as long as the node has a lease to lose and keys of before in memory. That is the quick way; what the next term rests on is item 2, and a step that has not read the rows of its term yet drops the keys before it does. A node that loses the lead and has it back before that look begins anew too, since the state is of one pair of term and epoch. A step and a withdrawal ask with the lock held whether their pair is still the one served, or taken over now (`Leadership::may_change_memory`), and change nothing when it is not. A key that was certified meanwhile is dropped before its record. None of this counts as a failed step, and a withdrawal answers `503` `not_leader`.
  6. **A keys reload** reads the rows again, verifies each with the new keys and keeps what they vouch for. When the rows cannot be read it takes the certificates this node knows, and a server that never could read them stays without a key. The next key is made at once when the issuer key is another one, and one that the old issuer key certified and that did not sign yet is not used. `delegated_key_lifetime_seconds` and the other two settings are read at a start only; a file with others gets a warning.
  7. **The withdrawal** clears the memory, reads which keys were in force up to an hour before, marks the rows and writes its record, in that order. For a caller with the rights of a tenant the record comes first and must succeed. What the store refuses is owed: no key is trusted, read or made until the store took it, and a keys reload does not bring them back. The record of a withdrawal that was made later names the caller who asked. The record uses the checkpoint slack only when a key went out of memory or a row was marked. The store marks by time and not by `kid`, so a clock that is far ahead would leave the keys of before unmarked: `known.rs` keeps the rows of the term by the time that passed, each for the longest time it was learned with, and the withdrawal is made as of the end of the first of them when that is more than an hour ago by the clock. The other way was a call of the store that marks by `kid`, on three stores; it would mark nothing that this does not.
  8. **The answer is `200` when the reload after a withdrawal is refused**, with `refused` in it. The CLI prints both and ends with exit status 1. The CLI and the SDKs send `withdraw_delegated_keys` only when it is asked for, since a server of an older release refuses a member it does not know.
  9. **The bound on what restarts add** is `Schedule::wait_for_room`: 128 keys above the ordinary number without a wait, and then one key in every 1/128 of the time a key is listed. The key in turn never waits. It counts the rows and not the starts, so nothing new is stored and a new leader counts the keys of the ones before it. `checks.delegated_key` is `waiting` meanwhile. An ordinary number above 512 refuses the start.
  10. **`insert_delegated_key` that answers `false`, or an error,** is followed by a read of the row. Only the very certificate, not withdrawn, is taken for the row that was to be written. Anything else is refused and recorded with `token_key_conflict`.
  11. **A change back to direct signing** starts the manager with no times: it reads the rows, lists the keys until their time, can withdraw them, and makes none. Its thread runs only while something is left to do: rows that could not be read, a withdrawal the store refused, or, on a node of a cluster, keys to drop when the lead is lost (item 5). `/readyz` shows the check only when that fails. The JWKS has a `Cache-Control` as long as one of these keys is in it.
  12. **A retired tenant.** `tenant_name_retire` withdraws the keys of the name in its own transaction, on both stores. A key that is stored for the name after that keeps the name from being served again until an hour past its time (`tenant_name_keys_in_force`); the store checks this in the transaction of the reuse, and the server before it writes a record.
  13. **`attenuo tenant import`** writes the rows to the new file named with `--delegated-keys-out`, one JSON object a line, before the copy, and refuses a source that has rows when no file is named. The target gets no row of them. The file is synced to disk before the copy begins, and is removed when the import does not happen. A file that is there is never written over. It is taken when it holds these very rows, so that the command can be run again after a commit that was not confirmed, and refused otherwise. The report says how many rows there were and where they are.
  14. **The lists of ADR-0043.** `delegated_keys` is kept at the removal of a tenant, with the audit log's own remains; the amendment there says why and what may go later.
  15. **How many rows.** By calculation, 8,909 a year for a tenant with the defaults, and 12 to 18 GB a year for 2,000 of them. A row may go a day after its `verify_until` when it was never withdrawn and the audit record of its key was pruned, with its certificate in that archive. No archive has certificates today: the export formats 2 to 4 have the header, entries and checkpoints. The work on the prune has to add a line for them (a new format version), the check of that line in the CLI and both SDKs, a check that the archive has the certificates before a row goes, and the migration that lets the prune delete such a row.
  16. **A condition of accepting the setting.** While delegated keys sign, the public key that verifies the audit checkpoints is published nowhere. No section may accept `token_signing = "delegated"` before PR 4 publishes `/.well-known/attenuo-audit-keys.json`.
  17. **What PR 4 finds.** `Manager::changed_at` is the one place that asks since when an issuer key is in use, and `Manager::start` the one place where a change to delegated signing begins; the key history and the overlap for tokens that the issuer key signed directly go there.
  18. **The JWKS body** is made once for each second it is asked for in and kept with the keys it is of (`IssuerKeys::jwks_body`), since anybody can ask for it and the list may have some hundred keys after many starts.
  19. **What reads the issuer's keys on main** and what it does with delegated ones. `Verifier::from_jwks`, the CLI and both SDKs take a delegated key as any Ed25519 key of the JWKS; the set has no end times, so they learn of an end when they read it again. The statement for a token broker is signed with the delegated key in use, and so a broker reads the JWKS again on an unknown `kid`. The full rollback check reads the `[issuer]` keys of the config again for the audit chain (`issuer_keys::read_again`): it takes no delegated key, and refuses a file that lists one as a retired key, as a reload does. The digest of the keys in force has the `kid`s of the issuer keys and never a delegated one, so a new key or a withdrawal changes no digest and needs no `--accept-cluster-digests`. The ceilings and the count of deliveries that a dropped key signed are about checkpoints, and a delegated key signs none.
  20. **Beside customer-held keys** ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md)). The table `delegated_keys` is on that ADR's list of what stays clear, so `store enable-encryption` leaves it as it is, and a compaction and a store import copy it as in any store. The records `admin.keys.delegate` and `admin.keys.withdraw` are sealed. Without the customer's key no new key is made, and the start and the withdrawal go on (item 25 of the ADR-0041 amendment). A key that the issuer key certified and that cannot be recorded is thrown away, so an outage of the encryption key service costs one signature for each try, with pauses of up to 60 s. `attenuo tenant import` refuses a source with encrypted values before it looks at these rows. The tests are in `encryption/store_tests/delegated_tests.rs`, with a server that has both, which no config can start yet.
  21. Each mutation was applied, the tests run, and the change reverted. The tests are those of `delegated_keys/manager_tests.rs` and `schedule.rs` unless a file is named; "(HTTP)" are those of `tests/delegated_keys.rs`, "(cluster)" those of `tests/cluster_postgres.rs`:

      | Mutation | Tests that fail |
      |---|---|
      | A new key signs at once, before it was published for its time | `the_next_key_is_listed_before_it_signs_and_the_old_one_after` and thirteen more, `the_next_key_is_listed_first_and_signs_later` and one more (HTTP) |
      | A key signs from its `not_before` | the first of these and five more |
      | A key leaves the certificates, or the token set of the issuer, at `not_after` | the same test, `delegated_keys_are_listed_and_certified_until_their_time` (`issuer_keys.rs`) and more |
      | The signature of a certificate is not checked; the server does not check it at a read | `a_certificate_for_something_else_is_refused` (`attenuo-token`), `a_row_the_issuer_key_did_not_sign_is_not_trusted` |
      | `Debug` of a key shows one field more; a published certificate has one member more | `the_private_key_is_in_no_output` (`attenuo-token`), `a_token_verifies_with_the_published_keys_and_their_certificates` (HTTP) |
      | A takeover does not take the keys, or does not read the rows | all of the tests of these keys (cluster) |
      | A takeover waits for the keys with no limit | `a_takeover_waits_for_the_token_keys_for_a_short_time_only` (cluster) |
      | It waits 10 s also when less than 20 s are left | `the_wait_for_the_token_keys_leaves_half_of_the_time_that_is_left` (`takeover.rs`) |
      | A node that lost the lead keeps its state, or its keys in memory | `a_new_leader_lists_the_old_keys_and_the_old_leader_signs_nothing_more`, and its twin (cluster) |
      | A node that leads again goes on with the key of the ended term | `a_node_that_leads_again_at_once_begins_anew` |
      | A takeover does not drop the keys of before; it drops them from the state only, or from the keys in force only; it does so outside its term (4) | `a_refused_takeover_leaves_no_delegated_key_in_memory`; `a_takeover_drops_the_keys_of_an_earlier_term_first` |
      | A takeover asks for its term before it has the lock and not after | `a_takeover_that_waited_past_its_term_drops_nothing` |
      | A takeover waits for a step that waits for the authority | `a_takeover_does_not_wait_for_a_step_that_waits_for_the_authority` |
      | A new term, or the end of one, keeps the mark of a failed step; with direct signing the status says nothing of rows that are not read yet, says it on a node that does not serve, or goes on saying it after the read, a keys reload or a withdrawal (6) | `a_new_leader_is_failing_until_it_has_read_the_rows` |
      | The first step of a term does not drop the keys of before when the rows cannot be read | `keys_that_another_leader_withdrew_are_not_trusted_again` |
      | Neither of them drops the keys, and with direct signing no thread does | the three tests of the two rows above, `a_key_withdrawn_on_one_leader_is_not_trusted_by_a_leader_of_before` (cluster) |
      | With direct signing no thread runs for the keys of before; it is not started after a reload that brought them back, or after a takeover (3) | `a_node_that_signs_with_the_issuer_key_drops_the_keys_of_before_with_the_lead` |
      | A certificate names the node `single`; a row has no epoch | the two tests of a new leader |
      | A withdrawal goes on without the lead; one that is owed goes into a later term | `a_withdrawal_owed_by_an_ended_term_is_not_made_later` |
      | A key that was asked for before a reload or a withdrawal is used; a reload does not count as a change | `a_key_that_was_planned_before_a_change_is_not_used` |
      | A certificate of an issuer key that was replaced meanwhile is used | `a_certificate_of_an_issuer_key_that_was_replaced_meanwhile_is_not_used` |
      | Two steps may ask for a key at one time | `two_steps_at_once_make_one_key` |
      | After a new issuer key the next key waits for its turn, or takes over at the end of the old one only | `after_a_reload_the_old_key_signs_until_one_of_the_new_authority_was_listed` and one or two more, `a_keys_reload_keeps_the_key_in_use_and_has_the_next_one_certified` (HTTP) |
      | A reload stops the key in use | the same and four more |
      | A reload keeps a key whose issuer key is gone | `a_reload_that_drops_the_authority_takes_its_keys`, `a_keys_reload_that_drops_the_issuer_key_ends_the_keys_it_certified` (HTTP) |
      | After such a reload the next key waits for the pause | the same two |
      | A next key of the old issuer key is used | `a_next_key_of_the_old_authority_is_not_used_after_a_reload` |
      | A retired issuer key certifies with no end | `a_retired_authority_certifies_nothing_long_after_the_change` |
      | A delegated key is taken as a retired issuer key, at a start or at a reload | `a_delegated_key_among_the_retired_keys_refuses_the_start`, `a_reload_refuses_a_delegated_key_among_the_retired_ones`, `a_delegated_key_listed_as_a_retired_issuer_key_is_refused` (HTTP) |
      | A reload that cannot read the rows drops all keys, or forgets that they were read | `a_reload_without_the_rows_keeps_the_keys_it_knows` |
      | Such a reload counts rows that were never read as read | `a_reload_does_not_count_rows_that_were_never_read_as_read` |
      | A reload reads the keys again whose withdrawal is owed | `a_withdrawal_that_the_store_refuses_is_owed` |
      | A withdrawal asks the store first, or leaves the memory as it is | `a_withdrawal_that_the_store_refuses_is_owed` and four or more, and as many (HTTP) |
      | A step of an ended term goes on when the node leads again | `a_step_of_an_ended_term_changes_nothing` |
      | A key that was certified while the term ended is recorded and stored | `a_key_certified_as_the_term_ends_is_dropped` |
      | A withdrawal does not ask for its term again after the wait | `a_withdrawal_that_waited_past_its_term_changes_nothing` |
      | An end of the term in a withdrawal is a fault of the server, or counts as a failed step | `a_withdrawal_whose_term_ends_in_it_answers_not_leader`, `a_key_with_a_row_that_was_not_published_is_listed_by_the_next_start` |
      | A withdrawal that comes first in a term does not begin it | `a_withdrawal_before_the_first_step_of_a_term_is_of_that_term` |
      | A withdrawal goes by the clock alone, or forgets the rows before the store took it (2) | `a_withdrawal_on_a_clock_far_ahead_takes_the_keys_of_before`, `an_owed_withdrawal_on_a_clock_far_ahead_takes_the_keys_of_before` |
      | A row that was made, read at a start, or read at a reload is not kept in mind (3) | `a_row_is_known_however_the_node_learned_of_it` |
      | A row that is learned of again is kept in mind for the last time and not the longest | `a_row_learned_of_again_is_never_forgotten_earlier` (`known.rs`), `a_reload_on_a_clock_ahead_does_not_shorten_what_a_withdrawal_knows` |
      | A row that ended exactly an hour ago does not move the time of the withdrawal | `a_row_is_known_by_the_time_that_passed` (`known.rs`) |
      | The rows are kept in mind after the store took a withdrawal, at once or later, or into the next term (3) | `a_withdrawal_that_finds_no_key_says_so`; `an_owed_withdrawal_is_of_the_operator_who_asked_last_and_is_made_once`; `a_new_term_knows_no_rows_of_the_one_before` |
      | The answer does not say that no key was withdrawn | `a_withdrawal_is_recorded_past_the_bound_of_unsigned_records` (HTTP) |
      | A withdrawal that took nothing uses the checkpoint slack | the same |
      | One that follows an owed one, which took the keys, may not use it | `a_withdrawal_after_an_owed_one_that_took_keys_may_use_the_slack` |
      | A withdrawal that is made leaves an older one owed, or an owed one is recorded as another operator's | `an_owed_withdrawal_is_of_the_operator_who_asked_last_and_is_made_once` |
      | A withdrawal or a reload leaves the pause of earlier failures, or its length (4) | `a_withdrawal_and_a_reload_end_a_long_pause` |
      | A withdrawal leaves the mark of a step that failed | `after_a_change_back_a_damaged_row_takes_the_old_keys_only` |
      | The set with a new key loses the longest lifetime of a token, or the paths of the key files (2) | `a_new_key_changes_neither_the_longest_lifetime_nor_the_files_of_the_keys` |
      | A new leader that finds no row puts no empty list in force, so its JWKS has no `Cache-Control` | `a_new_leader_without_a_key_says_how_long_to_keep_its_empty_list` |
      | The end of the server does not wait for a key that is being recorded and published | `the_end_waits_for_a_key_that_is_being_published` |
      | A keys reload does not warn that the times are read at a start only | `a_keys_reload_keeps_the_key_in_use_and_has_the_next_one_certified` (HTTP) |
      | The refusal of a withdrawal is not recorded | `a_withdrawal_that_the_store_refuses_is_a_503_and_is_made_later` (HTTP) |
      | The route does not put the record first for the operator of a tenant | `the_withdrawal_of_a_tenants_operator_needs_its_record` |
      | A keys reload does not say that no key signs | `a_keys_reload_says_that_no_key_signs` (HTTP) |
      | A key that ended counts for the bound on what restarts add | `a_key_out_of_turn_waits_when_many_are_in_force` |
      | A certificate leaves the memory when its time is up | `an_ended_key_is_found_again_when_the_clock_is_set_back` |
      | The JWKS body is made at each request, or kept past its second (2) | `delegated_keys_are_listed_and_certified_until_their_time` (`issuer_keys.rs`) |
      | The full check takes a file with a delegated key among the retired ones, or with `token_signing = "delegated"` (2) | `the_issuer_keys_are_read_again_by_the_rules_of_a_reload` (`tenancy/cluster_tests.rs`) |
      | Rows that cannot be read stop a withdrawal, or the answer does not say it | `a_withdrawal_takes_the_rows_that_cannot_be_read`, `a_withdrawal_takes_a_row_that_cannot_be_read` (HTTP) |
      | The keys of the last hour are not named | `a_withdrawal_takes_every_key_and_the_next_one_signs_at_once` |
      | A failed record is an error of the withdrawal; there is no record; the record never comes first | `a_withdrawal_stands_without_its_record_unless_that_has_to_come_first`, `a_withdrawal_stands_while_the_audit_log_fails` (HTTP) |
      | The record may not use the checkpoint slack | `a_withdrawal_is_recorded_past_the_bound_of_unsigned_records` (HTTP) |
      | A withdrawal that the store refused is not tried again, or gets no record | `a_withdrawal_that_the_store_refuses_is_owed`, `a_withdrawal_that_the_store_refuses_is_a_503_and_is_made_later` (HTTP, the first of the two) |
      | A reload that is refused after a withdrawal is an error; the withdrawal is left out | `a_withdrawal_needs_no_key_service` and one more; seven (HTTP) |
      | No key is made before the answer to a reload | three (HTTP) |
      | There is no bound on the keys of restarts, or a start waits for ever | `starts_over_and_over_do_not_grow_the_list_without_a_bound` |
      | The next key in turn waits too; a key that is used later counts as the newest | `the_next_key_in_turn_never_waits_for_room`; `a_key_out_of_turn_waits_when_many_are_in_force` |
      | A schedule that lists more than 512 keys is taken | `times_that_would_list_too_many_keys_refuse_the_start` |
      | An insert that answers `false` counts as written; an error is not followed by a read; the same row is refused; another one, or a withdrawn one, is taken; the refusal is not recorded (6) | `a_row_that_is_there_already_is_read_back_and_compared` |
      | After a change back the rows are not read | `after_a_change_back_the_keys_in_force_are_listed_until_their_time` and two more, `after_a_change_back_the_keys_of_before_are_trusted_until_withdrawn` (HTTP) |
      | After a change back a row that cannot be read stops the start | `after_a_change_back_a_damaged_row_takes_the_old_keys_only` and two more |
      | The thread does not start after a change back, or never ends | `the_thread_ends_when_nothing_is_left_to_do` |
      | The JWKS has no `Cache-Control` after a change back, or keeps it when the keys are gone | `after_a_change_back_the_keys_in_force_are_listed_until_their_time` |
      | Retiring a name leaves its keys | `a_retired_name_keeps_none_in_force` (conformance, SQLite), `a_retire_on_postgres_commits_its_record_and_its_row_together` (`tenancy/cluster_tests.rs`) |
      | An error of that withdrawal does not stop the retire | `a_retire_that_cannot_withdraw_the_keys_does_nothing` (`attenuo-audit`, SQLite) |
      | A name with a key in force is served again | the conformance case above (the store), `a_retired_name_with_a_token_key_in_force_is_not_served_again` (the server, `tenancy/names_tests.rs`) |
      | The import says nothing of the rows, writes the file at a dry run, leaves it after a failure, or writes over a file that is there (4) | `the_delegated_keys_of_a_source_go_to_a_file` (`tests/postgres/tenant_import.rs`) |
      | A file that is there is taken whatever it holds, or when it holds more rows than the source, or is always refused; a dry run does not look at it (4) | the same |
      | `[issuer.gcp_kms]` takes `token_signing = "delegated"`: at the check of the section, or in the check all sections share | `the_check_of_the_section_refuses_delegated_signing` (`external_signer/gcp_kms_tests.rs`); `no_section_takes_delegated_yet` (`config/token_signing.rs`) and `a_section_that_cannot_work_is_refused_before_anything_is_sent` (`tests/gcp_kms_signer.rs`) |
      | With the key at Google: a keys reload drops the key in use, or takes a delegated key as a retired one | `a_keys_reload_at_google_keeps_the_rules_of_delegated_keys` (`tests/gcp_kms_signer.rs`) |
      | A key in use is kept under any issuer key | `a_key_in_use_is_kept_only_under_a_named_authority` and two more (`attenuo-token`) |
      | The CLI always sends the new member, or ends with 0 after a refused reload | `key_reload_prints_the_kids`; `key_reload_withdraws_the_delegated_keys_first` (`attenuo-cli`) |
      | A start whose first key cannot be recorded without the key of `[encryption]` is refused | `a_server_without_its_encryption_key_starts_and_makes_a_token_key_later` (`encryption/store_tests/delegated_tests.rs`) |
      | A start goes on whatever the cause is that its first key cannot be recorded | `a_key_without_a_record_is_not_stored_nor_published` |
      | An SDK does not send the member, or does not show `withdrawal` or `refused` | `test_keys_reload_tells_a_withdrawal_from_the_reload_after_it` (Python), "tells a withdrawal from the keys reload after it" (TypeScript) |

      Three things can be changed with no test of their own failing. A step that was made and then waited for the lock again notes its result only when the state is still of its term; the wait is too short for a test to end a term in it. The second is that a key that signs at once also clears the next key. Such a key is made only when the next one cannot sign, and a next key never signs outside its own times, so nothing signs with it either way. The third is the check that a row's issuer key is among the keys of `[issuer]`, which is made before the certificate is verified. The verification refuses the same row. That check is there for a log line that says why.

### PR 4. The audit key and the rollback guard. Security review.

- **Scope.** An optional audit key per backend, wired at the `open_storage` seam; its public keys in `/.well-known/attenuo-audit-keys.json`, never in the token JWKS; `CheckpointKeys` and `check_external_audit_kids` over the audit set; a key history in the store (each signing `kid`, its source, and from when to when it signed tokens directly, for the overlap of a change to delegated signing), the overlap in the issuer (PR 3, As built 3a item 10), and the start and reload refusing, for every key source, when a `kid` that signed as an external key is no longer trusted. A setting for public keys that verify the audit chain only, `[issuer] previous_audit_key_paths`, for retired audit keys: they never join the JWKS for tokens.
- **Tests.** Checkpoints signed by the audit key verify with `audit verify --jwks <audit set>`; a token signed by the audit key is refused; a move from Vault back to a file key that forgets the Vault keys is refused at start, and one that keeps them starts; a file-only history is not refused (today's behaviour); after direct, delegated, direct and delegated signing, a direct token of the last period is taken until its overlap ends and refused after it, and a restart does not make the overlap longer.
- **Mutations.** Standard 9; skip the history check for file keys when the `kid` signed as external; count the overlap from the first change to delegated signing.
- **Must not break.** Deployments without an audit key: the same JWKS and checkpoint keys.
- **PR 4a, as built.** The table `key_history` on SQLite and Postgres (schema version 31, one new table, no other table read or changed) and the trait `KeyHistoryIn` for the memory, SQLite and Postgres audit logs, in `attenuo-audit`: `src/key_history.rs`, `src/sqlite/key_history.rs`, `src/postgres/key_history.rs`, and the two `migrations.rs`. No server reads or writes the table yet: the audit key, the guard and the writer come in later steps. Choices, and what those steps have to know:
  1. **The number of the schema** is one constant, `KEY_HISTORY_SCHEMA`, which both lists of migrations, the start-up checks and the tests use. The versions of the two stores and the documents say it too.
  2. **Rows are only added.** A period begins at a row and ends at the next row of its kind, so nothing has to be written when a server stops, and no login needs the right to change a row. `n` is the order, 1, 2, 3 ... for each tenant. Both stores refuse any other number, also from a writer past the store. `at` is the time of a clock and may go back.
  3. **A read gives the rows of the table or an error.** An event this build does not know, a row that does not check, a number that is missing before another one and more than 10,000 rows are errors: a shorter answer could hide the end of a period. Each error names the tenant, the row and what to do. A `source` this build does not know is kept and counts as a key outside the server (`KeyHistoryRow::is_external`). So a new key service needs no schema step, and a new event does. The table does not count its rows elsewhere, so a read does not show that rows are missing after the last one, or that all are. The audit log can: it is signed, and its checkpoints name their keys and their times. So the step that writes the history (4d) has the server compare the two at a start and at a takeover: rows that end with another key than the newest checkpoint names, although that checkpoint is the younger of the two, are fewer than the log needs, and so is an empty history beside a log with checkpoints, unless the store was upgraded and has had none.
  4. **`kid` is the digest of `public_key`.** The store's code checks that at every write and every read, and `attenuo store import` does. The guard on Postgres checks it too, so that table takes no row that a read refuses: `every_check_of_a_history_row_holds` reads back each form the schema takes. It needs `sha256(bytea)`, which Postgres has from version 11 on. SQLite has no SHA-256, so there the store's code is the only check.
  5. **The forms are in the schema**, because a change of them later is a step of its own: `n` from 1 to 10,000, and no source `file` for `audit_before` and `audit_dropped`. The first says what a key service lists, the second that a key outside the server was dropped; no later step writes either for a key file.
  6. **A full history** takes no further row. At two rows for a change of a key and one change a day that takes 13 years. The [server design](server.md#repairing-the-key-history) has a whole script for each store to shorten a history, to take its rows from a backup, and to take one row out or correct it. The tests run every one as it stands there. A shortened history does not say that it was shortened: its first row may be one without `first_known`, and the period of an older row that was kept seems to last until the next row of its kind that was kept. So the step that reads the history (4d) must not take the first row for the first key there was.
  7. **`add_key_history` fails when another writer came first**, and says to read the history again. The rows were planned from a history that is no longer the newest, so the store does not number them again.
  8. **The caller leaves the epoch out.** The store fills it in from the leader fence. It is null on SQLite and after an import.
  9. **A row is on disk before the call returns** (`synchronous=FULL`, `synchronous_commit = on`), so it can be written before the first signature of a key.
  10. **`log_names_signer` reads names and checks no signature.** It has the floors of `signing_kids`, and for the default tenant the same chains, those without a key of their own. It also finds a row that `signing_kids` leaves out because it does not verify. On Postgres it asks the prune anchors of the tenants' chains too, as `signing_kids` does on SQLite and not on Postgres. It is not fenced.
  11. **A change unit** adds rows with `ClusterChange::record_key_history`. The unit of the default chain has no tenant's scope, so this statement runs in the default tenant's and the unit's is put back after it. Rows that are refused leave the unit usable.
  12. **A log that takes no more entries still takes rows.** A fenced write of its own does not ask for the state of the signer or the bound of the unsigned entries (`a_log_that_refuses_entries_still_takes_history_rows`), so the reload that repairs a signer can write its row.
  13. **`attenuo store import`** copies the rows, those of the platform too, and refuses a row that does not check and a history with a gap (`bad_value`) before it writes anything. It refuses a target that holds rows. **`attenuo tenant import`** copies none, since they say where another server held its keys, and reports how many it left.
  14. **`READER_VERSION` is not changed**, since no audit record changes. `compatible_from` is the version of the table on Postgres, because the start-up check of an older build refuses a login with grants on a table it does not know.
  15. **The removal of a tenant keeps its rows** ([ADR-0043](../decisions/0043-removing-a-tenants-data.md) section 6), with the last checkpoint they explain.
  16. **Tenants.** Every method names the tenant from the start, and the platform is one of them. The first writer in the server is for the default tenant. The writers for the tenants and the platform chain are a step of their own; until then those chains have no history, also with tenancy on.
  17. Each mutation was applied, the tests run, and the change reverted. Tests with no file named are cases of the conformance suite (`tests/conformance/cases/key_history.rs`). The mutations of SQLite's code and of the common code ran against the memory and SQLite stores, those of Postgres's code against `tests/postgres`, and those of `log_names_signer` there against the suite too.

      | Mutation | Tests that fail |
      |---|---|
      | SQLite: an update passes the triggers, or a delete does (2) | `a_row_is_only_added` (`tests/key_history.rs`) |
      | Postgres: the guard lets an update pass, or a delete; there is no trigger for a truncate (3) | `a_history_row_is_only_added` (`tests/postgres/key_history.rs`) |
      | `n` may skip a number (each store) | the same two, and `every_check_of_a_row_holds`, `every_check_of_a_history_row_holds`, `the_runtime_role_only_adds_history_rows` |
      | The rows come in the order of `at` (each store) | `add_and_read_back`, `two_writers_at_once_leave_no_gap`; `a_pruned_store_round_trips` and `history_rows_commit_with_their_change_unit_or_not_at_all` (Postgres) |
      | The check of a column, of either end of `n`, of `longest` against `event` or of `source` against `event` is taken out of the schema (SQLite 13, Postgres 12) | `every_check_of_a_row_holds`, `every_check_of_a_history_row_holds` |
      | Postgres: the guard does not compare `kid` with the key, or makes it in another form (2) | `the_guard_holds_a_kid_to_its_key`, with 252 keys |
      | `kid` is not compared with the key by the store | `add_and_read_back`, `a_history_changed_behind_the_store_is_an_error` |
      | An event that is not known reads as `audit` | `a_history_changed_behind_the_store_is_an_error` |
      | A `source` that is not known counts as a file | `add_and_read_back`, `every_source_but_a_file_is_external_also_an_unknown_one` (unit) |
      | A read passes over a number that is missing, or does not check its rows (2) | `a_history_changed_behind_the_store_is_an_error` |
      | A read takes any number for `first_known`, or its error names no row or no way out, or gives a repair for an event of a newer build (4) | `an_error_of_a_read_names_the_row_and_the_way_out` (unit) |
      | A key file may have the two events of a key service, or a new row is not checked (2) | `a_new_row_is_checked_and_an_event_goes_with_its_source` (unit) |
      | A read has no bound | `a_history_past_its_bound_is_an_error` |
      | A writer may bring any number above the highest, or an epoch (2) | `add_and_read_back` |
      | A statement does not name the tenant | `each_tenant_keeps_its_rows` (SQLite); `another_tenant_keeps_its_rows_and_its_tenant` and, for the tenants' chains, `the_log_names_a_signer_that_does_not_verify` (Postgres) |
      | SQLite: an add is committed without `synchronous=FULL` | `an_add_is_synced` (unit) |
      | SQLite: an add does not end a transaction that was left open first | `an_add_does_not_commit_what_was_left_open` (unit) |
      | Postgres: two writers take no lock | `two_writers_of_one_history_end_in_one_row` |
      | Postgres: the epoch is not filled in | `a_node_that_was_replaced_adds_no_history` and two more |
      | `log_names_signer` counts verified rows only, or leaves out the anchors or the chains of the tenants (3) | `the_log_names_a_signer_that_does_not_verify` |
      | It leaves out the anchors of the default chain (SQLite: `audit_anchors`) | `the_edges_of_a_prune_name_their_keys` |
      | It leaves out the anchors of the tenants' chains (`tenant_audit_anchors`) in a tenant's own answer (each store) | the same, run for another tenant |
      | It leaves them out in the default tenant's answer (each store) | `the_default_answer_takes_a_tenants_anchor_and_not_the_platforms_chain` |
      | It counts the platform's chain for the default tenant (each store) | the same |
      | Postgres: the floor is off by one, so the checkpoint at the boundary of a prune does not count | `the_edges_of_a_prune_name_their_keys` |
      | Postgres: the floor is asked before the anchors | `the_key_of_an_unfinished_prune_is_named_to_a_handle_that_lost_it` |
      | `log_names_signer` has no floor (each store) | the same, `the_log_names_the_keys_of_what_it_retains` |
      | A chain with a key of its own counts for the default tenant | `the_chains_of_the_tenants_count_as_signing_kids_counts_them` |
      | A change unit does not set the default tenant's scope, or does not put its own back (2) | `history_rows_commit_with_their_change_unit_or_not_at_all` |
      | The runtime role gets `UPDATE`; the start-up check takes `UPDATE` and `DELETE` for granted (2) | `the_runtime_role_only_adds_history_rows`, `a_runtime_login_has_what_the_history_needs_and_no_more` |
      | A migrate run leaves wider grants of the runtime role on the table | `a_migrate_run_takes_back_wider_grants_on_the_history` |
      | The guard is not compared with the migration's at start | `a_replaced_guard_function_is_refused_at_open` |
      | A build of the version before runs on the new schema | `the_migration_adds_the_history_and_rewrites_no_table` |
      | `attenuo store import` does not know the table, or refuses the platform's rows (2) | `a_pruned_store_round_trips` and most tests there that import a file |
      | It takes rows of the platform in every table | `a_source_this_build_cannot_read_is_refused` |
      | It copies a row that does not check, or a history with a gap (2) | `a_source_this_build_cannot_read_is_refused` |
      | It takes a target that holds rows of the table for empty | `a_target_that_is_not_empty_is_refused` |
      | `attenuo tenant import` counts no rows, or does not look for rows of other tenants in the table (2) | `a_report_says_what_was_copied`, `a_source_that_served_tenants_is_refused` |
      | The undo that makes a file of an older version for the tests leaves the table | 22 tests of `tests/migrations.rs` |

      The scripts of the repair were changed in the same way, in the text of the server design. The tests are in `tests/key_history.rs` and `tests/postgres/key_history.rs` under the same names, and unless a store is named the change was made for both:

      | Change of a script | Tests that fail |
      |---|---|
      | Shorten: 999 or 1,001 rows (2) | `the_owner_shortens_a_history_as_the_design_says`, `a_shortened_history_counts_its_rows_and_not_their_numbers` |
      | It counts numbers and not rows | `a_shortened_history_counts_its_rows_and_not_their_numbers` |
      | It leaves out one of the four tables that name keys, keeps keys that none names, keeps every row of a needed key or one for all events, or takes the rows of tokens by key, one for both events or none (11) | `the_owner_shortens_a_history_as_the_design_says` |
      | Backup: the younger rows are lost, keep a gap, are of every tenant, or are all rows of now; a gap in the backup is closed (5) | `the_owner_takes_a_history_from_a_backup` |
      | One row: every row is taken out, or every other one (2) | `the_owner_takes_one_row_out_or_corrects_it` |
      | Each script: the rows of every tenant are kept or deleted; the trigger stays on, is not put back or is another; the rows keep their numbers, or a column is lost; a table of the script stays; the lists at the end are gone; on Postgres the platform's scope is not set | the test of that script |
      | Each script: the check for a wrong name is gone | `a_tenant_name_written_wrong_is_an_error` |
      | Each script: there is no transaction, or (SQLite) the check before the end does not look for the trigger or does not roll back | `a_repair_that_fails_half_way_changes_nothing` |
      | Each script, SQLite: `BEGIN` without `IMMEDIATE` | `a_repair_beside_a_writer_does_not_begin` |
      | Each script, Postgres: it does not take the lock of the table first | `a_repair_beside_a_writer_waits_and_keeps_its_row` |
      | Backup, SQLite: the trigger is dropped by its name alone, so the one of the backup can go | `a_lost_trigger_comes_back_and_the_backup_keeps_its_own` |
      | Each script: the rows come in the order of `at` (8 places) | the test of that script |
      | The commands: no `-X`, no `ON_ERROR_STOP`, no scope for the copy out of the backup, no `-bail` (4) | `a_repair_that_fails_half_way_changes_nothing`, `the_owner_takes_a_history_from_a_backup` |

      The guard asks for the number after the highest, so it refuses an `n` outside its bounds first: the tests of the bounds take it away. The fence is not code of this step, and neither is `synchronous_commit`: every write transaction of the store starts with them.

- **PR 4b, as built.** The third job of a key in the issuer, and the end of the trust in direct tokens, in `attenuo-token` only: `issuer.rs` and `delegation.rs`, with corrected comments in `verifier.rs`, `detached.rs`, `signer.rs` and `lib.rs`. No server calls any of it and no setting turns it on. New: `Issuer::with_audit_key`, `Issuer::trust_previous_audit_key` (a PEM) and `trust_previous_audit_public_key` (32 raw bytes), `Issuer::trust_previous_token_key` and `trust_previous_token_public_key` in the same two forms, and `Issuer::trust_directly_until`. Choices, and what the later steps have to know:
  1. **Which key is in which set.**

      | Key | Signs | Verifies the audit log (`trusted_public_keys`) | Verifies tokens (`token_public_keys`, `verifier`) | May have certified a token key |
      |---|---|---|---|---|
      | issuer key, no audit key | the log, certificates, and tokens in direct mode | yes, first | in direct mode; else until `trust_directly_until` | yes |
      | issuer key beside an audit key | certificates, and tokens in direct mode | only when listed for the log | the same | yes |
      | audit key | the log | yes, first | no | no |
      | another version of the audit key | nothing | yes | no | no |
      | retired key (`trust_previous_key`; one of `previous_public_keys`) | nothing | yes | yes; in delegated mode until `trust_directly_until` when that was called | yes, when the caller names it |
      | retired key for tokens only (`trust_previous_token_key`; one of `previous_public_keys`) | nothing | no | the same as a retired key | yes, when the caller names it |
      | key for the audit log only | nothing | yes, last | no | no |

  2. **A key has one job.** `with_audit_key` refuses an audit key, or another version of it, that is the issuer key, a retired key (which another version of the issuer key is too), a delegated key, trusted or withdrawn, or an earlier issuer key that certified a delegated key this issuer was given. A key for the log only must be none of these but the issuer key (item 3), and must not be listed twice. A retired or a delegated key must not be one for the log. For the earlier issuer key the issuer remembers who signed each certificate it took, also when the delegated key is withdrawn later; the copy of item 7, which lists no delegated key, starts with none. The same memory keeps an earlier issuer key from becoming a delegated one. Whichever call comes second is refused, so the order does not matter: every order of the calls gives the same issuer or an error. The error names the `kid` and what the key is already. A refused call changes nothing; `with_audit_key` takes the issuer, so a refused one is gone.
  3. **Two keys may be listed for the log although they have a job.** The audit key and its versions, which adds nothing: a new audit key is listed ahead of its use, and stays in the file after. And the issuer key: when it signed the log before it got an audit key beside it, its checkpoints verify only so. It stays the issuer key then, signs tokens and certifies. The rule that a key for the log is no authority therefore leaves out the issuer key of this issuer.
  4. **The audit part is a key and its versions.** `with_audit_key` takes another `Issuer`, since that is what a key service section gives, and refuses one that has an audit key, keys for the log only or for tokens only, or delegated keys, or that signs with delegated keys: these would be lost without a word. Its configuration is not used. A second audit key is refused, also the same one again.
  5. **The self-test** signs twice with each external key, over a message that names the key. The audit key's two are of the audit class, as all of its signatures are, and an error of its own begins with `the audit key: `. An `Issuer` that is tested before it is given to `with_audit_key` knows nothing of that and asks in the token class, so the server has to join the two first and test once.
  6. **What stays about the issuer key:** `key_id`, `public_key_pem`, `signer_backend`, `signs_deterministically`, `secret_material` and `certify`. A caller that wants the key of the audit log asks `detached_signer().kid()`. A caller that compares the signer of a chain with `key_id()` has to change with the audit key, besides those that read the list of all keys.
  7. **The copy.** `Issuer` is not `Clone`. `without_delegated_keys` keeps the audit key, its versions, the keys for the log and what each retired key is for, and leaves out the ends of direct trust. For the issuer key that refuses its direct tokens until the end is given again. For a retired key it means no end, as `previous_key_paths` says without a history. So the server gives every end again each time it builds an issuer, the ends of the retired keys too.
  8. **The end of direct trust** is for the issuer key or a retired key of an issuer that signs with delegated keys. It is exclusive, and holds for tokens, approvals and `ou_sig`. A retired key that never signed a token itself gets a time that has passed. `VerifiedToken::trusted_until` has the end, so a kept token stops there. A key has one end: the same again is accepted and another one refused, so a server that computes the end anew builds a new issuer. `Verifier::key_ids` goes on naming a key past its end, as it does for delegated keys.
  9. **`Debug`** shows the public half of the audit key when there is one, and is what it was otherwise.
  10. **Not checked: a certificate made for a key of the log.** `certify` does not look at the audit keys, as it does not look at the retired ones: a delegated key is random and made in the process. A certificate for such a key is refused wherever one is read.
  11. **Without the new calls nothing changes.** `tests/key_sets.rs` makes every sequence of up to four of the older calls (7,381) and compares each answer and each output with a small model of the rules. That test uses no new call and passes on the code before this step as well. A second test puts an audit key at each place of every sequence of up to three calls: every answer and everything about tokens stays the same.
  12. **A retired key and the log.** A retired key verifies the log as well, since the issuer key signs the log when there is no audit key. For an issuer key that had an audit key beside it all its life this is more than it needs, so `trust_previous_token_key` lists a retired key for tokens and certificates only. It is refused for the issuer key, for a key that verifies the log and for a delegated key, and those calls refuse a key listed so, in either order. The same key again adds nothing. The issuer cannot know what a retired key signed, so the caller decides, and `trust_previous_key` goes on to mean both. A checkpoint that a key listed for tokens only did sign verifies no more.
  13. Each mutation was applied, the tests run, and the change reverted. The tests are those of `tests/audit_key.rs`; "(sets)" are the two of `tests/key_sets.rs`, "(unit)" those of `delegation.rs`. "And five more" counts the tests there were when the mutation was run; some of the tests added later fail with it too:

      | Mutation | Tests that fail |
      |---|---|
      | The audit key certifies | `the_audit_key_signs_the_log_and_the_issuer_key_certifies` and five more |
      | A key for the log only, the audit key, or another version of it verifies tokens (3; standard 9) | `a_token_of_a_key_for_the_log_is_refused`, `an_audit_key_changes_nothing_about_tokens` (sets) and seven more |
      | The keys for the log are among the earlier authorities | `the_issuer_key_leaves_the_audit_set`, `an_audit_key_changes_nothing_about_tokens` (sets) and one more |
      | A certificate by a key for the log is accepted when a caller names that key | `a_certificate_by_a_key_for_the_log_is_refused` |
      | A certificate for a key of the log is accepted | `a_certificate_for_a_key_of_the_log_is_refused` |
      | The issuer key stays in the audit set beside an audit key | `the_issuer_key_leaves_the_audit_set`, `an_audit_key_changes_nothing_about_tokens` (sets) |
      | The end is inclusive: in the verifier, in the token set, or a nanosecond later for direct tokens only (3) | `direct_tokens_are_trusted_until_their_end` and one to five more |
      | The log is signed with the issuer key beside an audit key | `the_audit_key_signs_the_log_and_the_issuer_key_certifies` and two more |
      | `without_delegated_keys` loses the audit key | `a_fresh_issuer_keeps_the_keys_of_the_log`, `an_audit_key_changes_nothing_about_tokens` (sets) |
      | `without_delegated_keys` takes the ends over | `an_end_is_for_the_issuer_key_or_a_retired_one` |
      | The audit key may be the issuer key, or a retired one | `a_key_has_one_job` |
      | The audit key may be a delegated one | `a_certificate_for_a_key_of_the_log_is_refused` |
      | The versions of the audit key are not checked | `a_key_has_one_job`, `a_certificate_for_a_key_of_the_log_is_refused` |
      | The versions of the audit key are lost | `the_issuer_key_leaves_the_audit_set` and five more |
      | An earlier issuer key that certified a delegated key is not remembered, or is forgotten when that key is withdrawn (2) | `an_earlier_authority_is_no_key_of_the_log_afterwards`, and for the first `the_order_of_the_calls_never_gives_a_key_two_jobs` and one more |
      | It is remembered by `trust_delegated_key` only, or by `keep_delegated_key` only (2) | `an_earlier_authority_is_no_key_of_the_log_afterwards`, and for the second two more |
      | It is taken as the audit key, as another version of it, as a key for the log only, or as a delegated key (4) | `an_earlier_authority_is_no_key_of_the_log_afterwards`, `the_order_of_the_calls_never_gives_a_key_two_jobs` |
      | A second one for the same delegated key is not remembered; one that was named and did not sign is, or the issuer key (3) | `only_an_authority_that_signed_is_remembered` |
      | `without_delegated_keys` remembers the earlier issuer keys | `an_earlier_authority_is_no_key_of_the_log_afterwards` |
      | A key for tokens only verifies the log | `a_key_for_tokens_only_verifies_no_log`, `the_order_of_calls_for_different_keys_does_not_matter` |
      | It verifies no token; it gets no end (2) | the same |
      | `without_delegated_keys` forgets that it is for tokens only | `a_key_for_tokens_only_verifies_no_log` |
      | Its end is ignored; it is not among the earlier authorities; listed twice it is refused, or doubled; the issuer key may be one, or is ignored without an error; it may be weak (7) | `a_key_for_tokens_only_verifies_no_log` |
      | A key for tokens only may be a retired key for both, with or without an effect, a key of the log or a delegated one (4) | `the_order_of_the_calls_never_gives_a_key_two_jobs` |
      | A key for tokens only may be the audit key, another version of it, a key for the log only, or a retired key for both (3) | the same |
      | A second audit key replaces the first | `an_audit_key_is_given_once_and_plain` |
      | The audit part may have keys for tokens only | `an_audit_key_is_given_once_and_plain` |
      | The audit part's key in a file signs the tokens | `each_key_in_a_file_signs_what_is_its_own`, `an_audit_key_changes_nothing_about_tokens` (sets) |
      | The configuration of the audit part is used; `signer_backend`, `signs_deterministically` or `public_key_pem` is about the audit key (4) | `an_audit_key_brings_nothing_but_its_keys` |
      | The self-test's error of the audit key loses its kind or its backend (2) | `the_self_test_signs_with_each_key_its_own` |
      | A key past its end that is added to the verifier again is trusted without one | `direct_tokens_are_trusted_until_their_end` |
      | The audit part may have an audit key, keys for the log only, a delegated key, trusted or withdrawn, or sign with delegated keys (5) | `an_audit_key_is_given_once_and_plain` |
      | A key of the log is taken as a retired issuer key | `a_key_has_one_job`, `a_fresh_issuer_keeps_the_keys_of_the_log` |
      | A key for the log only may be a retired one, may be listed twice, or may be weak (3) | `a_key_has_one_job` |
      | A key for the log only may be a delegated one | `a_certificate_for_a_key_of_the_log_is_refused` |
      | A key for the log only does not verify the log | `the_issuer_key_leaves_the_audit_set` and three more |
      | A key that is named twice is in the audit set twice | `the_issuer_key_leaves_the_audit_set` |
      | A key of the log can be withdrawn as a delegated one | `a_key_has_one_job`, `a_certificate_for_a_key_of_the_log_is_refused` |
      | The issuer key certifies no more once it is listed for the log | `an_issuer_key_listed_for_the_log_still_signs_and_certifies` |
      | The end of a retired key is ignored; that of the issuer key is ignored, or has no effect as an end (3) | `direct_tokens_are_trusted_until_their_end`, `an_end_is_for_the_issuer_key_or_a_retired_one` |
      | An end is taken by an issuer that signs directly, or for a `kid` that is no issuer key; another end replaces the first, or is ignored without an error (4) | `an_end_is_for_the_issuer_key_or_a_retired_one` |
      | The self-test leaves out one of the two keys, asks for the audit key in the token class, or does not say which key failed (4) | `the_self_test_signs_with_each_key_its_own` |
      | The secret material is made with the audit key | `the_audit_key_signs_the_log_and_the_issuer_key_certifies` |
      | `Debug` does not show the audit key, or has the member without one | `debug_shows_the_public_audit_key`, and for the second `an_issuer_without_an_audit_key_is_what_it_was` (sets) |

- **PR 4c, as built.** The setting `[issuer] previous_audit_key_paths`, the document `/.well-known/attenuo-audit-keys.json`, and three lists of `kid`s in place of one. In the server only; the CLI and the SDKs learn the document in a step of their own. No config gives an issuer an audit key yet (4e), so the parts that need one are tested with an issuer made in the test. The making of the issuer moved to `issuer_load.rs` in a commit of its own. Choices, and what the later steps have to know:
  1. **Three questions.** `IssuerKeys::audit_kids` is what the log verifies with, its signer first. `token_config_kids` is the issuer key and the retired keys of `previous_key_paths` and of the key service. `all_kids` is both, each once. A check whether two holders have one key, or whether a key was a delegated one, asks `all_kids`. The check that the log keeps its keys, at a reload and at a start with an external signer, asks `audit_kids`, and `keys_reload_drops_current` asks `token_config_kids`. Who signs a chain is `detached_signer().kid()` and not `key_id()`: `give_chain_key`, the way back after a failed takeover, and the platform chain ask that now.
  2. **The document.** `keys` is the audit set in the form of the JWKS, `alg` and `use` too, so its entries are those of the JWKS to the byte. `authorities` has the keys that signed the certificates in force at that second, the issuer key first. Without an audit key the issuer key is in both. The body is made once a second, as that of the JWKS. The answer has `Cache-Control: public, max-age=300` always. Only the leader answers, on every listener that has the JWKS, and under `/t/{tenant}` with the tenant's keys. The platform chain's keys stay at `GET /admin/platform/audit/keys`.
  3. **`changed` is more than the list of all keys.** A key that moves from one list to the other leaves that list as it was, but not what is trusted. A reload compares the token set and the audit set as well. The moved key is in neither `added` nor `removed`. A warning names it, when its tokens end and when they verify again, and `audit_only_kids` in the answer, the record and the log says which keys verify no token. The member is left out where there are no such keys before and after, so nothing changes without the list.
  4. **The digest of the keys.** The text of before, then `audit <kid>` when the key that signs the log is not the issuer key, then `audit-only <kids>`, sorted, for every other key of the audit set that is no retired issuer key: the files of the list, the other versions of the audit key, and the issuer key when it is listed beside an audit key. Without any of these the text is the one of before, to the byte. **A retired key for tokens only is not told from one for both:** a step that gives a config such keys has to name them in the digest.
  5. **What is refused.** The list is held to one rule at a start and at a reload, by one function: a key twice or in both lists, and a version of the issuer key that the key service still gives, are `key_duplicate`; a delegated key of any age is `key_file_delegated`. The signing key may be in the list. `previous_key_paths` stays as lenient at a start as it was. So a version in Vault is unpinned and listed in one edit.
  6. **Every way to read the keys again reads the list:** a start, the keys reload, a takeover, the full rollback check after a lost connection, the report of the files on disk, and the check of an import that no key has two holders. All of them make an issuer with an external key through `ExternalKey::issuer` and add the files through `trust_audit_key_files`, so an audit key has one place to be joined.
  7. **Texts.** The refusal and the warning about a dropped audit key are those of before when neither the file nor the keys in force have the list. With it they name the list and say "the audit keys" and not "the JWKS".
  8. **A tenant's file** cannot have the setting, and a tenant's key directory has no such list.
  9. **For 4e.** Three rules have no test that reaches them through a config, since they differ only beside an audit key: that the drop check asks the audit set and not all keys, that `changed` compares the audit set, and the signer of the platform chain. `IssuerKeys::list_of`, which names the list of a key for a message, would call the audit key itself a file of `previous_audit_key_paths`, and `tenancy/held.rs` has to count the pins of the audit key.
  10. Each mutation was applied in a copy, the tests run, and the copy thrown away. "(unit)" are the tests of `issuer_keys.rs` and `cluster_status.rs`, "(cluster)" those of `tests/cluster_postgres.rs`:

      | Mutation | Tests that fail |
      |---|---|
      | The audit set is in the JWKS (standard 9) | `a_key_for_the_audit_log_only_verifies_the_log_and_no_token`, `a_version_moves_to_the_audit_list_when_it_is_unpinned` and more than ten others |
      | A key of the list verifies tokens too | `a_key_for_the_audit_log_only_verifies_the_log_and_no_token` and four more |
      | `authorities` is merged into `keys` | `an_authority_is_listed_apart_from_the_keys_of_the_audit_log` (unit) |
      | `authorities` is always empty; it has every issuer key, with or without a certificate (2) | the same (unit), and for the second `without_the_setting_the_document_has_the_keys_of_the_jwks` |
      | `keys_reload_drops_current` asks the audit set | `the_signing_key_does_not_move_to_the_audit_list_unasked` |
      | `keys_reload_drops_audit_key` asks the token keys | `a_key_for_the_audit_log_only_verifies_the_log_and_no_token` and two more |
      | The start with an external signer asks the token keys | `a_version_moves_to_the_audit_list_when_it_is_unpinned` |
      | The digest changes for a config without the setting; it leaves out the listed keys, or the audit key (3) | `the_keys_digest_names_audit_keys_only_where_there_are_some` (unit) |
      | `changed` compares all keys only | `a_key_for_the_audit_log_only_verifies_the_log_and_no_token` |
      | The warning about tokens is for removed keys only | the same, and `the_signing_key_does_not_move_to_the_audit_list_unasked` |
      | The start, or the reload, does not read the list (2) | `a_bad_audit_list_is_refused_at_a_reload_and_at_a_start` and three to five more |
      | A key may be in both lists | the same |
      | A version the key service gives may be in the list | `a_version_moves_to_the_audit_list_when_it_is_unpinned` |
      | The keys that are read again for the rollback check, or for the report of the files on disk, leave out the list (2) | `a_new_leader_keeps_the_old_keys_for_the_audit_log_only` (cluster) |
      | A delegated key is looked for in `previous_key_paths` only | `a_delegated_key_listed_as_a_retired_issuer_key_is_refused` |
      | `all_kids` leaves out the keys for the log | `the_default_keys_reload_refuses_the_platform_chains_key` and five more |
      | The check of an import leaves out the list | `the_kids_are_those_a_started_server_holds` |
      | A chain keeps the issuer key as its signer beside an audit key | `a_chain_signed_by_the_issuer_key_beside_an_audit_key_is_put_right` |
      | A failed takeover takes the issuer key for the signer of the log | `a_failed_takeover_puts_the_audit_key_back_on_the_chain` |
      | The list is a section that needs a restart | `section_digests_name_the_sections_that_differ` and six more |
      | An agents reload does not say that the list differs | `an_agents_reload_says_when_the_key_files_differ` |
      | A tenant's file is not told where its keys are when it has the setting | `a_tenant_file_naming_a_key_location_is_refused` |
      | The document has no `Cache-Control` | `without_the_setting_the_document_has_the_keys_of_the_jwks` |
      | The body of the first second is served for ever | `an_authority_is_listed_apart_from_the_keys_of_the_audit_log` (unit) and two more |
      | A standby answers the document | `a_new_leader_keeps_the_old_keys_for_the_audit_log_only` (cluster) |
      | The route is in no list of the leader's routes, or of the listener for forwarded certificates (2) | `every_route_is_classed_any_node_or_leader_only`, `every_route_is_decided_for_the_forwarding_listener` |
      | The texts name the list for a config without it | `dropping_the_current_key_needs_allow_drop_current` |
      | A tenant's keys are compared with the platform's without the list | `a_key_of_the_platforms_audit_list_is_refused_to_a_tenant` |
      | The refusal of a file that cannot be read does not name one of the list | `a_key_file_that_cannot_be_read_in_time_ends_the_reload` |
      | The answer or the record does not name the keys for the log only; a key that verifies tokens again is not told (3) | `a_key_that_moves_back_to_the_token_keys_is_named` |

- **PR 4c-cli, as built.** The CLI, the Python SDK (sync and async) and the TypeScript SDK ask `/.well-known/attenuo-audit-keys.json` for the keys of the audit log. The console and the CLI show `audit_only_kids` and the warnings of a keys reload. Choices:
  1. **The JWKS only on a 404**, which is the answer of a server from before the document. Any other failure is an error. The plan had the SDKs without this way back; they have it too, so that all three clients follow one rule. A `404` `tenant_unknown` goes to the JWKS as well, which answers the same. A proxy's `404` in front of a newer server leads there too: the CLI says on stderr that it took the JWKS, and the answer of the SDKs then has no `format`. The JWKS has no key that is for the audit log only, so the steps that add such keys have to look at this way back again.
  2. **`keys` only.** `authorities` is never read as keys of checkpoints.
  3. **The platform chain** keeps `GET /admin/platform/audit/keys`.
  4. **A saved document** is what `--jwks`, `--jwks-dir` and `--source-jwks` take as well as a saved JWKS.
  5. **No test per kind of signer:** no client depends on it.
  6. Each mutation was applied, the tests run, and the source restored:

      | Mutation | Tests that fail |
      |---|---|
      | A client falls back to the JWKS on any error | `the_jwks_is_taken_on_a_404_only` (CLI); in `test_audit_keys.py` and `audit-keys.test.ts`, the cases that expect an error and no request for the JWKS |
      | `authorities` is read as keys of checkpoints | `the_jwks_is_taken_on_a_404_only`; `test_authorities_verify_no_checkpoint` (sync and async); "takes no authority for a key of checkpoints" |
      | No client falls back on a 404 | `the_jwks_is_taken_on_a_404_only`; `test_a_server_from_before_the_document_gives_its_jwks` and two more; "asks the JWKS of a server from before the document" and two more |
      | `format` is not checked | `the_jwks_is_taken_on_a_404_only`; the Python and TypeScript cases of another format and of none |

### PR 5. AWS: shared SigV4 and credentials. Security review.

- **Scope.** SigV4 moved to `cloud/aws/sigv4.rs` (the S3 sink's requests unchanged). `cloud/aws/creds.rs`: `web_identity` (`POST` to a configured `sts_endpoint`, token file re-read each refresh, strict XML extractor), `container` (configured URL and token file), `static` (files, with a warning). One provider per connection, single-flight background refresh, `checks.signer_credentials`. `cloud/http.rs` with the client rules. Start refused when `[tenancy] egress_allow` covers a credential endpoint.
- **Tests.** The AWS SigV4 vectors, moved; fake STS and container endpoint: refresh before expiry, the token file re-read, concurrent callers sharing one refresh, failures on `/readyz`; the extractor's edge cases and a fuzz target; plain HTTP refused off the allowed literal addresses; the egress refusal.
- **Mutations.** Standard 7 and 8; read the token once at start; two concurrent refreshes.
- **Must not break.** The S3 sink's requests byte for byte.
- **As built.** Library code only: no config section names a cloud signer, so nothing in a running server builds a client or a provider, and `/readyz`, the config and the error codes are unchanged. `cloud/aws/sigv4.rs` holds the code moved from the S3 sink, which keeps its names by re-export. `cloud/http.rs` is a client bound to one endpoint; `cloud/aws/creds.rs` the sources of credentials, and `cloud/refresh.rs` the provider that keeps them fresh (one file until PR 7, which shares the provider); `cloud/aws/xml.rs` the reader of the STS answer, with the fuzz target `sts_credentials_xml`; `cloud::check_egress` the egress check. Tests: `tests/aws_credentials.rs` (a fake STS and container endpoint over HTTP on loopback), `tests/cloud_http_proxy.rs`, and the unit tests of each file. PR 6 fills `CredentialSettings` from its section, calls `check_egress` at start when tenancy is on, and shows `CredentialProvider::status` as `checks.signer_credentials`. Where the ADR left a detail open:
  1. The refresh thread is the only code that asks for credentials after the start. Callers that need new ones wait for the refresh in progress and share its outcome. A failed refresh is tried again after 1 s, then after twice as long each time, up to 60 s. A refresh starts 1 s after the end of the one before it at the earliest, whatever that one gave, so callers cannot ask faster however short the credentials live. The start tries three times when the endpoint cannot be reached or answers `5xx` or `429`, or when STS answers `400` with `IDPCommunicationError`, `Throttling`, `ThrottlingException` or `RequestLimitExceeded`. A provider dropped during a refresh gives the request up and logs nothing.
  2. The status follows the time left only, as ADR section 4 says: a failed refresh with more than 5 minutes left is a log line, and the status stays `ok`. Expired credentials are never handed out: when those of the last refresh have expired and it is too soon for another one, the caller gets an error of the kind `Expired`.
  3. An answer whose `Expiration` has passed is refused. Credentials are refreshed at least every 12 hours, whatever their expiry.
  4. `RoleSessionName`, which STS requires, is always `attenuo`. No `DurationSeconds` is sent, so sessions last the default 3,600 s.
  5. The container source may have no token file, since ECS may give none. The members it reads (`AccessKeyId`, `SecretAccessKey`, `Token`, `Expiration`) are still unverified (ADR section 10).
  6. A token file that others can read is taken, with a warning at start: Kubernetes chooses the mode of a projected token. The files of a static key must not be open to others.
  7. `ca_pem_path` gives the only roots trusted for its endpoint, as for Vault. The credential endpoint has a setting of its own, apart from the one of the KMS endpoint.
  8. Plain `http://`, and any request to a loopback address, never uses a proxy from the environment. Requests to an `https://` name may, through a tunnel the proxy cannot read.
  9. The reader of the STS answer refuses `&` and `<!` anywhere in the document, and each of the four elements, and of the three around them, given twice or in any other place.
  10. The egress check reads ranges as `egress_allow` does, and covers the IPv6 addresses too: `fd00:ec2::254` (AWS instance metadata) and `fd00:ec2::23` (EKS Pod Identity agent), both named in the source of the AWS SDK, and `fd20:ce::254` (Google Cloud metadata), as Google documents it. A range of NAT64 addresses is not read as the IPv4 addresses in it. Limit: the container source takes plain `http://` to the IPv4 addresses only, so it refuses `http://[fd00:ec2::23]`, and a cluster with IPv6 only cannot use Pod Identity with it.

  Mutations, each applied, seen to fail the test named, and reverted:

  | Mutation | Test that fails |
  |---|---|
  | Follow a redirect (standard 7) | `a_redirect_is_not_followed` |
  | Take plain `http://` to any host (standard 7) | `plain_http_is_refused_off_the_literal_addresses_before_anything_is_read` and `plain_http_is_taken_to_the_listed_literal_addresses_only` |
  | Take plain `http://` to `localhost` (standard 7) | `plain_http_is_refused_off_the_literal_addresses_before_anything_is_read` |
  | Send a request that is not for the client's endpoint (standard 7) | `a_client_sends_to_its_own_endpoint_only` |
  | Use the environment's proxy for plain `http://` (standard 7) | `requests_in_plain_http_or_to_loopback_do_not_use_the_environments_proxy` |
  | Use the environment's proxy for `https://` to a loopback address (standard 7) | `requests_in_plain_http_or_to_loopback_do_not_use_the_environments_proxy` |
  | Show the secret key in `Debug` (standard 8) | `no_secret_reaches_a_log_line_or_debug_output` |
  | Show the path of the container's URL in the `Debug` of the settings | `no_secret_reaches_a_log_line_or_debug_output` |
  | Log the web identity token (standard 8) | `no_secret_reaches_a_log_line_or_debug_output` |
  | Pass on the JSON parser's message, which can quote the answer (standard 8) | `an_answer_that_is_not_credentials_is_refused_and_not_quoted` |
  | Log the path of the container's URL (standard 8) | `no_secret_reaches_a_log_line_or_debug_output` |
  | Show an answer's body in `Debug` (standard 8) | `a_secret_header_is_sensitive_and_its_error_does_not_quote_it` |
  | Read the token file once at start | `a_refresh_comes_before_expiry_and_reads_the_token_file_again` |
  | Let each waiting caller start a refresh of its own | `concurrent_callers_share_one_refresh` |
  | Refresh at expiry instead of at two thirds | `a_refresh_comes_before_expiry_and_reads_the_token_file_again` |
  | Hand out expired credentials | `failed_refreshes_show_as_expiring_then_failing` |
  | Give the outcome of a refresh without checking that it is still valid | `expired_credentials_are_never_an_answer` |
  | Hold the 1 s between refreshes only after a failed one | `credentials_that_live_shortly_do_not_let_callers_ask_more_often` and `expired_credentials_are_never_an_answer` |
  | Read the count of refreshes after the lock is released | `a_refresh_that_ends_after_the_look_is_the_answer` |
  | Go on with a refresh when the provider is dropped | `a_provider_dropped_during_a_refresh_ends_it` |
  | Take each STS `400` as a refusal | `the_start_tries_again_only_what_may_pass` |
  | Leave the wall clock, or the monotonic one, out of when a refresh is due (two mutations) | `a_refresh_is_due_when_either_clock_says_so` |
  | Use `block_in_place` in a runtime of one thread | `connect_works_inside_a_runtime_of_one_thread` |
  | Build the runtime before its thread starts | `a_thread_that_cannot_start_is_an_error` |
  | Drop valid credentials when a refresh fails | `a_failed_refresh_leaves_long_lived_credentials_ok` |
  | Leave `169.254.170.23`, `fd00:ec2::254`, `fd00:ec2::23` or `fd20:ce::254` out of the egress check (four mutations) | `egress_allow_must_not_cover_a_credential_address` |
  | Accept an element given twice | `each_element_is_there_exactly_once` |
  | Accept a second element around the four values | `each_element_around_the_values_is_there_once` |
  | Take a JSON array as the container's answer | `an_answer_that_is_not_credentials_is_refused_and_not_quoted` |
  | Accept an element in another place | `an_element_in_another_place_is_refused` |
  | Accept an entity | `entities_doctype_cdata_and_comments_are_refused` |

### PR 6. `[issuer.aws_kms]`. Security review.

- **Scope.** `external_signer/aws_kms.rs`: strict `region`, partition from the ARN, ARN Region equal to `region`, aliases and multi-Region keys refused, `GetPublicKey` and `Sign` checks, error mapping. Delegated mode only. Refused with tenancy on. `tests/fake_aws_kms/`. The migration test: a server on a file key with a signed audit log moves to AWS KMS through `previous_key_paths`, old tokens and the chain verify, then moves back with the guard of PR 4. `scripts/live-aws-kms-smoke.sh`.
- **Tests.** The backend suite (as `tests/vault_signer.rs`): checkpoints and certifications signed and verified; outage, throttling and recovery per class; wrong signature, `KeyId`, algorithm, `KeySpec`, SPKI; an alias, a multi-Region id, a Region mismatch, a partition mismatch; rotation to a new key ARN; credential expiry.
- **Mutations.** Standard 1 to 8; skip the `KeyId` check; send `ED25519_PH_SHA_512`.
- **Must not break.** The Vault suite.

### PR 7. GCP: access tokens from the metadata server. Security review.

- **Scope.** `cloud/gcp/token.rs`: `metadata` at `http://169.254.169.254` only (no names), shared provider, single-flight refresh.
- **Tests.** A fake metadata server: token read and refreshed, a name in place of the address refused, failures on `/readyz`.
- **Mutations.** Standard 7 and 8.
- **Must not break.** Nothing outside it.
- **As built.** Library code only, as PR 5: no config section, config key or error code, and nothing in a running server uses it. The refresh logic of PR 5 moved from `cloud/aws/creds.rs` to `cloud/refresh.rs` (`Provider`), which both clouds share; the AWS tests pass unchanged. `cloud/gcp/token.rs` holds the source `metadata`. Tests: `tests/gcp_token.rs` (a fake metadata server over HTTP on loopback), one more case in `tests/cloud_http_proxy.rs`, and the unit tests of both files. PR 8 fills `TokenSettings` from its section (the section's name and a timeout, no address), calls `TokenProvider::connect`, sends `AccessToken::as_str` as a bearer token through `cloud::http::secret_header`, calls `refresh` once when Cloud KMS refuses the token, calls `check_egress` at start when tenancy is on, and shows `status` as `checks.signer_credentials`. Where the ADR left a detail open:
  1. The settings hold no address. `connect` uses `http://169.254.169.254`; the tests reach their fake through `connect_at_for_tests`, which no setting leads to and which takes a loopback address only, beside the real one. A name is refused there too, also over `https://`. The IPv6 address of the metadata server (`fd20:ce::254`) is not used, so a host with IPv6 only has no token; `check_egress` covers it.
  2. The answer must be `200`, carry `Metadata-Flavor: Google`, and be a JSON object with `access_token` (printable ASCII, 32 KiB at most), `expires_in` (a whole number of seconds, one day at most) and `token_type` `Bearer`. Other members are read over. The names and the header are as Google documents them; no run against the real server has checked them (ADR section 10).
  3. The seconds of `expires_in` count from when the request was sent, so the expiry held is never later than the real one by the time the answer took.
  4. **The same token again.** The metadata server keeps a token and hands it out again, with a smaller `expires_in`, until about 5 minutes before it expires. A refresh at two thirds of the time left therefore gives the token in use, twice for a token of an hour: requests come with about 3,600, 1,200, 400 and 133 seconds left, and the last one gives a new token. That a refresh gave the same token is not a failure: the new expiry is kept, the next refresh is due at two thirds of what is left, and a `debug` line says so instead of the `info` line. Two such requests are at least 199 s apart while the server gives a new token below 5 minutes. A server that never did would be asked about five more times, at intervals that shrink to 1 s, and once the token has expired as after any failed refresh (1 s, doubling, up to 60 s).
  5. **What the status shows then.** `expiring` starts at 5 minutes left, about when the server first gives a new token, so it shows for up to about 200 s before each new token (167 s for a token of an hour), on a healthy host. `failing` does not show: a refresh always comes before the expiry. So `expiring` alone must not make `/readyz` fail or page anyone; an alert should wait for more than 5 minutes of it, or for `failing`.
  6. The same token is kept as the same value, so `refresh` answers a caller whose token was refused with that very `Arc`, and the caller knows that asking Cloud KMS again is no use. AWS credentials are not compared: each refresh gives a new value, as before.
  7. The expiry is held on the wall clock, as for AWS. A clock set back while refreshes fail can leave a token in use past its expiry; Cloud KMS refuses it.
  8. The start makes three tries, within about half a second when each is refused at once, as PR 5. The metadata server of GKE may need a few seconds in a new pod; the start then fails and Kubernetes starts the container again.

  Mutations, each applied, seen to fail the test named, and reverted:

  | Mutation | Test that fails |
  |---|---|
  | Follow a redirect (standard 7) | `a_redirect_is_not_followed` |
  | Take an `https://` URL, so a name, as the metadata server (standard 7) | `the_metadata_server_is_its_address_and_no_name` |
  | Take plain `http://` to `localhost` (standard 7) | `the_metadata_server_is_its_address_and_no_name` |
  | Use the environment's proxy for plain `http://` (standard 7) | `requests_in_plain_http_or_to_loopback_do_not_use_the_environments_proxy` |
  | Take an answer without `Metadata-Flavor: Google` | `an_answer_that_is_not_the_metadata_servers_is_refused_and_not_quoted` |
  | Send the request without `Metadata-Flavor: Google` | `the_token_is_read_and_refreshed_before_it_expires` and each test that connects |
  | Show the token in `Debug` (standard 8) | `no_token_reaches_a_log_line_or_debug_output` |
  | Log the token (standard 8) | `no_token_reaches_a_log_line_or_debug_output` |
  | Pass on the JSON parser's message, which can quote the answer (standard 8) | `a_token_is_read_strictly_and_never_quoted` |
  | Take another `token_type` | `an_answer_that_is_not_the_metadata_servers_is_refused_and_not_quoted` |
  | Take any `expires_in` | `a_token_is_read_strictly_and_never_quoted` |
  | Count the seconds left from the end of the answer | `the_seconds_left_count_from_the_request` |
  | Refresh at expiry instead of at two thirds | `the_token_is_read_and_refreshed_before_it_expires` |
  | Put a new value in place when the token is the same | `a_refused_token_that_the_server_hands_out_again_is_the_same_value` and `the_same_token_with_less_time_left_is_no_failure_and_no_loop` |
  | Take the same token as a failed refresh | `a_refused_token_that_the_server_hands_out_again_is_the_same_value` |

### PR 8. `[issuer.gcp_kms]`. Security review.

- **Scope.** `external_signer/gcp_kms.rs`: `endpoint` limited to `googleapis.com` hosts or a loopback address; `getPublicKey` and `asymmetricSign` checks with CRC32C; protection level logged and optionally pinned; delegated and direct modes. Refused with tenancy on. `tests/fake_gcp_kms/`. `scripts/live-gcp-kms-smoke.sh`.
- **Tests.** The backend suite, with wrong `name`, wrong CRC (one retry), `verifiedDataCrc32c` false, a protection level that does not match its pin, an endpoint outside the allowed hosts.
- **Mutations.** Standard 1 to 8; skip the `name` check; ignore `verifiedDataCrc32c`.
- **Must not break.** The Vault and AWS suites.
- **As built (direct mode).** `[issuer.gcp_kms]` with `token_signing = "direct"`: `external_signer/gcp_kms.rs` (the section's checks, `getPublicKey`, `asymmetricSign`, the errors), `external_signer/crc32c.rs` (by hand, with the vectors of RFC 3720), `config/gcp_kms.rs`; `external_signer/mod.rs` picks the one external signer of a config. Start, keys reload, `/readyz` (`checks.signer_credentials` too), the metrics and the cluster report take it as they take Vault. Tests: `tests/gcp_kms_signer.rs`, a whole server against `tests/fake_gcp_kms/` (metadata server and Cloud KMS over HTTP on loopback, run-time keys), and the unit tests of the files above.

  **Left.** `token_signing = "delegated"`, which PR 3c built and which every section refuses until PR 4, and `audit_key` (PR 4); tenants' keys (PR 9b; the section is refused with tenancy on, so `check_egress` has nothing to check yet, and `tenancy/held.rs` refuses it where it will have to read its `expected_kids`); ES256, the only way to an HSM at Google (ADR-0047 step 13d); federation from outside Google Cloud; a secret from a file for a version that does not sign deterministically (the core has it, no config key names it, so such a version refuses the start); the live run. `scripts/live-gcp-kms-smoke.sh` is written for it and nobody has run it. PR 0's probe has not been run either.

  Where the ADR left a detail open (the [amendment](../decisions/0041-cloud-kms-and-hsm-signers.md#amendment-the-google-cloud-kms-backend-as-built) has the decisions):
  1. The core has two changes. An error of the kind `MessageTooLarge` that the backend reports opens no window and does not show as a failure on `/readyz`; as the probe of an open window it closes it, since the service answered. It is counted in `signer_requests_total{result="message_too_large"}`. Until now only `max_message` could give this error, before the service was asked, and that is not counted. And a version needs `Debug`.
  2. A checksum that does not fit is `Unavailable`, so the one retry for it is the core's own, within the bound and the limiter.
  3. An attempt ends 25 ms before the core stops waiting, so the message says what was waited for, the metadata server or Google.
  4. A refused access token is kept until the core asks for a new one. When the metadata server gives the same token again, Google is not asked again.
  5. The config holds no address for the metadata server, and a test cannot give one there. The tests name their fake through `cloud::gcp::testing`, in their own process, for a loopback `endpoint`. No setting leads there.
  6. `endpoint` takes a host under `googleapis.com` and no path. There is no `ca_pem_path`: the public roots are used.
  7. The signer takes a share of the server's one limiter by the name `default`, as PR 2c gives it to the one for Vault: its self-test is always sent, and a reload that changes `max_signatures_per_second` names both limits.

  **Facts, read in Google's documentation on 2026-12-23** and never tried: the paths and members of [`getPublicKey` and `asymmetricSign`](https://cloudkms.googleapis.com/$discovery/rest?version=v1) (discovery document, revision 20261210), with the advice to retry a limited number of times when a checksum does not fit; `EC_SIGN_ED25519` is Ed25519 over the message itself, has software protection only, and is marked "Not recommended" because of quantum computers, as P-256 is ([algorithms](https://docs.cloud.google.com/kms/docs/algorithms)); no size limit is named for it; the public key can be read of an enabled version only ([key states](https://docs.cloud.google.com/kms/docs/key-states)); 6,000,000 tokens a minute for software keys and 100 for each operation, `RESOURCE_EXHAUSTED` with HTTP 429 beyond, also for bursts ([quotas](https://docs.cloud.google.com/kms/quotas)); the two permissions, and the predefined roles that have them ([roles](https://docs.cloud.google.com/kms/docs/reference/permissions-and-roles)); `AsymmetricSign` and `GetPublicKey` are Data Access entries of the type `DATA_READ`, which are off by default. **Not found there:** that two signatures of one message are equal, what a message that is too long is answered with, what is answered for a disabled version, whether a `429` has `Retry-After`. The price page was read in a copy of 2026-10-26 only.

  Mutations, each applied, seen to fail the test named, and reverted:

  | Mutation | Test that fails |
  |---|---|
  | Take a signature that does not verify (standard 1) | `a_refusal_and_a_bad_signature_are_not_asked_again` and `an_answer_that_is_not_what_was_asked_for_is_never_used` |
  | Sign with a version whose `kid` is not in `expected_kids` (standard 2) | `only_expected_kids_are_pinned` and 2 more |
  | Publish a verify-only version whose `kid` is not in `expected_kids` (standard 2) | `a_start_refuses_a_key_it_cannot_trust` |
  | Take a key of another algorithm (standard 3) | `a_start_refuses_a_key_it_cannot_trust` |
  | Take the last 32 bytes of any public key (standard 3) | `a_public_key_is_the_spki_of_an_ed25519_key` and `a_start_refuses_a_key_it_cannot_trust` |
  | Retry a `bad_response` (standard 4) | `a_refusal_and_a_bad_signature_are_not_asked_again` and `an_answer_that_is_not_what_was_asked_for_is_never_used` |
  | Retry a `429` (standard 4) | `a_refusal_and_a_bad_signature_are_not_asked_again` and 2 more |
  | One fail-fast window for both classes (standard 5) | `a_failing_class_leaves_the_other_one_signing` and 5 more |
  | Wait past the bound (standard 6) | `the_limiters_wait_is_part_of_the_bound` |
  | A token waits for the limiter (standard 6) | `a_retry_takes_a_slot` and 11 more |
  | An attempt does not end by its own time (standard 6) | `an_attempt_ends_before_the_time_it_was_given` |
  | Follow a redirect (standard 7) | `a_start_says_who_did_not_answer` and `an_answer_that_is_not_what_was_asked_for_is_never_used` |
  | Send the access token in plain HTTP to any host (standard 7) | `the_endpoint_is_googles_or_on_this_host` and `a_section_that_cannot_work_is_refused_before_anything_is_sent` |
  | Send the access token to any `https://` host (standard 7) | `the_endpoint_is_googles_or_on_this_host` and `a_section_that_cannot_work_is_refused_before_anything_is_sent` |
  | Log the access token (standard 8) | `no_access_token_and_no_answer_reaches_an_output` |
  | Show Google's answer in an error (standard 8) | `a_message_google_refuses_for_its_size_is_the_callers_to_change` and 7 more |
  | Show the access token in `Debug` (standard 8) | `debug_of_the_signer_holds_no_access_token` |
  | Skip the `name` check | `a_signature_is_taken_from_a_right_answer_only` and 2 more |
  | Ignore `verifiedDataCrc32c` | `a_signature_is_taken_from_a_right_answer_only` and `an_answer_that_is_not_what_was_asked_for_is_never_used` |
  | Ignore `signatureCrc32c` | `a_signature_is_taken_from_a_right_answer_only` and `an_answer_that_is_not_what_was_asked_for_is_never_used` |
  | Ignore `pemCrc32c` | `a_start_refuses_a_key_it_cannot_trust` |
  | Take an answer without its checksum | `a_signature_is_taken_from_a_right_answer_only` and 2 more |
  | Send a wrong `dataCrc32c` | `a_missing_permission_asks_for_no_new_access_token` and 17 more |
  | Keep a refused access token | `a_refused_access_token_is_replaced_once` and 2 more |
  | Get a new access token on a `403` | `an_answer_that_is_not_what_was_asked_for_is_never_used` |
  | Take a later refusal as one of the access token | `a_missing_permission_asks_for_no_new_access_token` |
  | Ask again with the token that was refused | `a_refused_access_token_is_replaced_once` |
  | Take a refusal for size as any other | `a_message_google_refuses_for_its_size_is_the_callers_to_change` |
  | Open the window on a refusal for size | `a_message_the_service_refuses_for_its_size_opens_no_window` and `a_message_google_refuses_for_its_size_is_the_callers_to_change` |
  | Leave the window open when the probe is refused for its size | `a_probe_refused_for_its_size_closes_the_window` |
  | Take an `INVALID_ARGUMENT` before the first signature as a refusal for size | `only_a_message_longer_than_those_signed_is_too_long` |
  | Do not warn of a pin no version has | `a_pin_that_no_version_has_is_named_in_the_log` |
  | Show the better of two access tokens' states during a reload | `the_worse_of_two_access_tokens_is_shown` |
  | Take every `INVALID_ARGUMENT` as a refusal for size | `a_message_google_refuses_for_its_size_is_the_callers_to_change` and `an_answer_that_is_not_what_was_asked_for_is_never_used` |
  | Ignore the `protection_level` pin | `a_start_refuses_a_key_it_cannot_trust` |
  | Take the section with tenancy on | `not_with_tenancy` |
  | Take a weak public key | `a_start_refuses_a_key_it_cannot_trust` |
  | Take `token_signing = "delegated"` | `a_section_that_cannot_work_is_refused_before_anything_is_sent` |
  | Take `[issuer.vault]` beside the section | `a_section_that_cannot_work_is_refused_before_anything_is_sent` |
  | Take `private_key_pem_path` beside the section | `a_section_that_cannot_work_is_refused_before_anything_is_sent` |
  | Do not show the access token's state on `/readyz` | `an_access_token_that_expires_is_not_sent` and 5 more |
  | Take a `429` as `unavailable` | `every_refusal_has_its_kind_and_quotes_nothing` and `a_used_up_quota_is_not_asked_again` |
  | Start when a checkpoint's key is missing | `a_rotation_goes_in_force_by_keys_reloads` |

### PR 9a. Tenant keys on AWS. Security review.

- **Scope.** `[tenancy.aws_kms.tenants.<tenant>]`; the shared provider, and shares of the one limiter as PR 2c gives them; tenancy accepted with `[issuer.aws_kms]`.
- **Tests.** Two tenants with the same agent, user and IdP names: own delegated keys, own JWKS, own audit key or the platform's as configured; a tenant with no pin has no keys; `tenant_key_shared`; one tenant at its rate share does not slow the other or the audit class.
- **Mutations.** Use the platform's key where the tenant's belongs; drop the per-tenant pin; one rate share for all tenants.
- **Must not break.** `[tenancy.vault]` and `keys_directory`.

### PR 9b. Tenant keys on GCP. Security review.

- **Scope.** `[tenancy.gcp_kms]` with `key_ring`, `key_prefix` and per-tenant pins; the platform-key collision refusal.
- **Tests and mutations.** As PR 9a, plus the key path built without the prefix.
- **Must not break.** As PR 9a.

### PR 10. `[issuer.pkcs11]` behind the `pkcs11` feature (Linux). Security review.

- **Scope.** `cryptoki`; open, check, hash and load one descriptor; key attribute checks; `CKM_EDDSA`, and AWS CloudHSM's own `CKM_CLOUDHSM_EDDSA`, chosen by a config key and never guessed; the module's limit on a message (16,000 bytes on CloudHSM) as `max_message`; session pool; PIN file; delegated and direct modes; `[tenancy.pkcs11]`. `deny.toml` checked. A CI job with a software token if one supports Ed25519 (PR 0 or this PR finds out); otherwise this PR waits (ADR open question 5). `scripts/live-pkcs11-smoke.sh`.
- **Tests.** Signing and verification; a module replaced between open and load still loads the hashed file (the test swaps the path after open); a wrong digest refused before loading; an extractable key refused; a stuck call abandoned at the bound.
- **Mutations.** Load by path after hashing; accept an extractable key; standard 1 to 3 and 6.
- **Must not break.** The default build has no `cryptoki`, `libloading` or new `unsafe` (`cargo tree` check in CI).
- **Two steps.** 10a, the section with `token_signing = "direct"` for the issuer key of a server with one tenant, for HSMs with `CKM_EDDSA`. 10b, the rest: see below.
- **As built (10a).** `crates/attenuo-server/src/external_signer/pkcs11/`: `check.rs` (the section's checks), `platform.rs` (where the feature compiles), `module.rs` (opening, checking and loading the module, one for each process), `token.rs` (the PKCS#11 calls the backend makes, as a small trait, and their one implementation over `cryptoki`), `fault.rs` (what each PKCS#11 error means), `login.rs` (the PIN and the login), `key.rs` (finding the token and the key, and what the key must be), `workers.rs` (the threads and what each does next), `sessions.rs` (the sessions, and which of them the HSM still knows), `lost.rs` (the threads lost to a module), `hsm.rs` (the `Backend`), and `fake.rs`, a token in memory for the tests. The decisions are in the [amendment of ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md#amendment-the-pkcs11-backend-as-built). Choices, and what 10b has to know:
  1. **The module is opened once.** Links are followed at that one open, as for key files, since vendors ship `libfoo.so` as a link; the owner, the mode, the digest and the load all use the descriptor. The directories above are not checked, as for key files: who can write there can stop a start, but the digest keeps another file from being loaded.
  2. **One module for each process.** `dlopen` knows a library by the name it was given, and `/proc/self/fd/<n>` names another file once the number is used again. So the descriptor stays open for as long as the process lives, also after a load that failed, and at most 8 loads are tried. The library is never finalized or closed: `cryptoki` closes it when its last handle goes, so one handle is given up on purpose. One case is left: a library that gives no list of functions, whose code ran, is unloaded by `cryptoki` before attenuo gets a handle. Holding it would take a call that opens a library, and all of those are `unsafe`. The descriptor is kept and the try counted before the module's code runs, so a load that panics or never ends is covered. Another digest at a reload is refused with "restart the server"; two vendor libraries, or two versions of one, side by side share state that nobody has specified. Any thread that loads is waited for 10 s.
  3. **No `unsafe` of ours.** `cryptoki` loads the module behind a safe function. The workspace keeps `deny(unsafe_code)`.
  4. **A module's answers are not trusted.** `cryptoki` sizes some buffers by the counts the module gives, and panics on some answers. A panic in a call is caught in the worker, which counts as an error of that call and closes its session. Attributes are asked for one at a time, and the size of each before its value and after it, since a missing boolean can otherwise read as `false`. `cryptoki` shows neither the code nor the length of the answer that has the value, so a token that withholds an attribute for that one call only is not noticed.
  5. **Which key.** One token by its label, with the serial number when several share it, and exactly one private key by `CKA_LABEL`, `CKA_ID` or both. No match and more than one are refused. The public key is read from the public key object with the same `CKA_ID`, or from the private key object, before the login and after it, since tokens differ. Both forms of the curve and of the point that PKCS#11 allows are taken, and SoftHSM gives each of them (one for a key it made, the other for one it imported).
  6. **Imported keys are warned about, not refused** (`CKA_LOCAL`, `CKA_ALWAYS_SENSITIVE`, `CKA_NEVER_EXTRACTABLE`). An import keeps the `kid` on purpose, and refusing it would make the change to an HSM a rotation always.
  7. **The PIN.** The memory of refused PINs is an HMAC with a key made at the start of the process. One login is tried at a time; other threads wait for its answer. A login that did not come back, or came back with an error that does not say whether the PIN was looked at, counts as refused. A PIN that worked before in this process gets 3 such answers in a row, at least 30 seconds apart: the HSM may be in trouble, or the PIN was changed and the module says so in a code of its own. A good login sets the count back. What is known of a PIN changes only with an outcome of that same PIN, so a wrong one in the file for a while gives the one before it no more tries. The session is asked again whether the user is logged in just before the PIN is sent, since another thread may have logged in meanwhile. The token's state is asked for and a session opened before the PIN is sent, so an outage that shows there costs no try. After "locked" there is no login until a restart, and none when the token says that one try is left. A new process does not remember: a supervisor that restarts a server with a wrong PIN tries it once for each start, which the guide says. Keeping the memory on disk would need a file that says something about the PIN. A takeover on Postgres reads the key again with a signer of its own beside the one in force (`issuer_keys::read_again`). That changes none of this: the memory belongs to the module and not to a signer, and while the signer in force has a session the user is logged in, so no PIN is sent. When none is left, the takeover's login is one like any other, with the same single try of a refused PIN. The HSM sees two sessions more until that signer is gone, which is as soon as the key was read; its lost threads count with the others, its self-test takes two slots of the one limiter, and nothing of it is put in force.
  8. **Threads and the queue.** A signer has at most `max_sessions` sessions and two threads more, made when they are needed. A caller that gave up is never answered, and the thread that comes back late works again when there is a place for it. When a call is given up or comes back, every pool of the module looks at its queue again: a call that no thread will take any more is told, also in the pool of another signer, and one that may go now goes. The audit log's calls are taken before the tokens', and with two sessions or more the tokens leave one session and one thread to it: `Backend::sign_once` is told the class for that. When only one session works, tokens use it too, since a restart of the HSM would stop them otherwise until a second one is open; not after another session hung, while a new one comes for it, since what hung that one may hang this one. The last thread, when no new one may be started, opens no session while one could sign on it. At most 256 calls of each kind wait. One that waited is made only while twice the time of the slowest of the last 16 signatures is left (at least a tenth, at most three quarters of `timeout_ms`), and one that nobody waits for is taken out of the queue. One that finds a free session is made whatever time its caller has left. So load never gives up a call that is under way, and a slow HSM loses no threads. What is dropped from the queue ends as `throttled` with "the HSM is behind": the core treats it as what its own limiter holds back (`Backend::OWN_QUEUE`), with no retry, no window and a count in `signer_rate_limited_total`; when an earlier attempt of the same signature failed, the last failure is the answer. A call that waited while no session worked ends as `unavailable` instead, so that the core asks again. No new thread is started while 8 are lost to the module. That is counted for the module, so that reloads do not add up. It is not the most that can be lost: that is 7 and the threads of all signers that are there at that time. A cap on both together would refuse a keys reload its first thread. Opening, testing and closing a session is waited for by nobody, so each has an end written down when it begins (5 s, or `timeout_ms` for a test) and counts as lost from then on. The threads of a signer that was replaced close their sessions, and a module may do that one after the other. They count as lost only when none of them has closed its session for `timeout_ms`; each one that does gives the others that time again. So a reload with 32 sessions takes no thread from the new signer. What bounds the threads then is the same count, that much later: sessions that never close stop every new thread, a reload's first one too. In between, each reload adds the threads of one signer. The threads are not joined at the end of the process.
  9. **Sessions.** The code is in `sessions.rs`, which calls nothing and waits for nothing.
     - *Opened between signatures.* A session takes 24 calls into the module and 3 for its test signature, a later login apart, and a signature 3 (counted with SoftHSM through OpenSC's `pkcs11-spy`). So a session belongs to the pool and not to a thread, and a free thread opens it. At most two at a time: one that hangs or is slow does not hold up the other, while the HSM sees at most two more than it was given. One alone while none works, since the first may have to log in and shows whether the HSM is back. A session that still closes counts among the two. The bound of 5 s is what a start gives its first session, so an HSM that needs more could not have started the server. One session more than are in use is kept, and two at least when `max_sessions` allows it.
     - *A test signature decides.* A restart of the HSM can show as any code, `CKR_DEVICE_ERROR`, `CKR_GENERAL_ERROR` or a vendor's own. After a failure of the kind `Unavailable` the other sessions are doubted and the one that failed signs the issuer's self-test message, checked under the key. A good answer ends the doubt of every session that was good when this one was opened. A bad one makes the session dead: another is opened in its place, and the oldest is tested, then the youngest, so three tests tell a restart whatever the number of sessions. Any good signature that began after the failure ends the doubt as well. Considered instead: to renew the doubted sessions one after the other, and to close all when a fresh one fails too. That cannot tell a message that the HSM never signs from a restart, so whoever sends such a message could use up the sessions and the logins.
     - *A signature that does not verify* speaks against its own session alone (`Went::Wrong`). It is checked in the job that made it, since nobody else can tell which session it came from, and handed on to the core all the same, which checks every signature itself: its answer, its count and its window are what they are for any wrong signature. The second check costs about a quarter of a millisecond in a build without optimisation. The session is tested. When the test fails, or when it gives a second wrong signature although the tests are good, it is replaced. When a new session's test does not verify either and none is good, one line in the log says that the key in the token was probably replaced. That line has a throttle of its own (`KEY_REPLACED`): the failures logged while other sessions were still good do not hold it back. With several sessions it comes when the last one was found out, about 2 s for each session with the audit log's signatures alone. While that lasts a signature that is asked for costs at most two openings, the fail-fast window comes after it, and no login is needed.
     - *Which session a signature takes.* A good one. When there is none it waits for a test or a new session until only the time it needs (item 8) and a tenth of `timeout_ms` are left, and then takes the best there is. When none can be opened and none may work, those who wait are told the reason at once, which is what lets the core read a new PIN within one signature. A refusal (the PIN or the key) that nobody heard is told to the next one that waits, once: no signature may have waited when the opening was refused, since the core pauses between two attempts, or another session could still work then (`Sessions::refusal`). Without that the signature would wait for the next opening to be refused too, and with a short `timeout_ms` its time is over before that.
     - *A login the module only believes in* ends when the application has no session. All sessions are closed, each when it is back, and then one is opened and logs in. At once when the module had said that the user was logged in and the new session shows that he is not (`CKR_USER_NOT_LOGGED_IN` to its test, or no private key); for any other failure that may pass only when nothing has worked for a second, less than the fail-fast window; and never for a refusal, or while a session works. Otherwise the last session is not closed before a new one is open, or when none can be opened beside it (`CKR_SESSION_COUNT`: a dead one is closed and the opening tried once more).
     - *When none can be opened*: while others sign the next try comes 5 s later at the earliest, and while none does, only when a signature waits and 100 ms after the last one failed (`RETRY_PAUSE`). A thread wakes for it. Another PIN from the file is no repeat of what failed, so one opening follows it at once (`Sessions::may_open_now`). A signature at `timeout_ms = 60` takes up a new PIN that way. Considered instead: a pause that is shorter with a short `timeout_ms`, for every failure. It would have asked an HSM that is away more often the shorter the timeout is. The pause holds whatever failed (the opening, its login or its test) and whatever else is under way: a session that is busy, or hangs, may still work, so those who wait are not told, and nothing else would slow the openings down. A failure is a warning once in ten seconds for each kind, and otherwise a debug line.
     - *Two signers on one module*, as during a keys reload. The login is the process's, and ends with its last session. So a signer that finds it gone, or closes all its sessions for a new one, has every signer of the module see to its own (`Lost::login_may_be_gone`): the sessions are doubted and tested, one good answer ends that, and when none works all are closed, also when nobody asks that signer for anything. An opening that began before the sessions were closed, and fails, does not end the reset: it says nothing of the new login.
     - *What is left.* With `max_attempts = 1` there is no second attempt, so a restart fails a signature. A restart whose first new session takes longer than a signature waits costs each class one fail-fast window, when it takes less than about 2 s. A login that is lost without the module saying so costs one with quick sessions, and two when a session takes 1.5 times `timeout_ms`. A module that leaves an operation open after a failure costs a session for each such failure. When that failure is a refusal for the size of a message, it is known only after the first time, which costs an attempt. The test signatures take no slot of the limiter and are in no metric. A keys reload at the very moment when the login is lost can fail, since its first session belongs to no signer yet and tells nobody; the signer in force finds out with its next signature, and the reload works after that.
     - A reload while the login stands does not check the PIN: `C_Login` would answer that the user is logged in, and logging out would stop the signer in force. For the same reason a PIN changed at the HSM does not end the sessions of a server that is logged in, which the guide and the threat model say.
     - *Measured* with the fake HSM, `timeout_ms = 1000`, `max_attempts = 2`, each call into the module taking as long as given. "Before" is when each thread opened its own session inside the time of a signature.

       | Case | Before | Now |
       | --- | --- | --- |
       | A token message that always fails, 4 sessions, 10 ms: audit signatures that failed | 0 of 17 (31 sessions opened) | 0 of 20 (none opened) |
       | The same, 40 ms | 8 of 13 | 0 of 19 |
       | The same, 50 ms | 7 of 12 | 0 of 19 |
       | One `CKR_DEVICE_ERROR`, 4 sessions, 40 ms: audit signatures and tokens that failed | 2 of 8, 40 | none (none opened) |
       | One `CKR_DEVICE_ERROR`, 16 sessions, 50 ms | 5 of 5, 81 | none (none opened) |
       | One `CKR_DEVICE_ERROR`, 4 sessions, a session takes 1.5 times `timeout_ms` (450 ms of 300) | 416 of 1,618 | 0 of 1,686 |
       | A token message that always fails, the same slow sessions | 77 of 89 | 0 of 119 |
       | The login lost, the module believes in it, at 1, 4 and 16 sessions: windows | 1, 2, 8 | none |
       | The same with the private key hidden | 1, 4, 16 | none |
  10. **Deterministic signatures are required.** `DETERMINISTIC` is true and the core's self-test signs twice, so an HSM that hedges is refused at the start with the self-test's message. `secret_material_path` waits for an HSM that needs it: it would be a new secret on the host for no known use.
  11. **Limits.** `max_message_bytes` is set by the operator and has no default. The 16,000 bytes of CloudHSM come with 10b. Without it the HSM's own refusal for a message's size is the `MessageTooLarge` that PR 8 gave the core: no window, and it closes the window it was the probe of. No session is tested or doubted for it (`Went::TooLong`). `CKR_DATA_INVALID` and `CKR_ARGUMENTS_BAD` count as such a refusal when the message is longer than every one signed since the start, the rule PR 8 has for `INVALID_ARGUMENT`. `max_signatures_per_second` is optional, as for Vault. The signer takes a share of the server's one limiter by the name `default`, as PR 2c gives it to the others, also without a limit. So with a limit of `rate` the server sends the HSM at most `rate` x (1 + `t`) signatures in any `t` seconds, and two more for the self-test of a keys reload, whatever the key was moved from. The test signatures of 9 come on top. The time in which the signer may wait for the slots of its self-test begins when the module is loaded and the key found, which can take longer than that by itself.
  12. **Where it is refused.** More than one key source, and tenancy, are refused at a start and at a keys reload, by functions of this backend that `state.rs` and `routes/keys.rs` call. A tenant's own file cannot have the section already. The environment cannot set any key of it. A build without the feature refuses the section and names the feature.
  13. **The words of the core.** Messages, metric help and error texts that named Vault alone name the section in use. Vault's own did not change. The log target stays `attenuo_server::vault_signer` for the core's lines; PR 6 still decides on it.
  14. **The keys file of attenuo is PKCS#8 version 2**, which OpenSSL 3.0 and SoftHSM's tool do not read. The guide has the commands that write version 1, and a test runs the guide's own text.
  15. **Tests.** `tests/pkcs11_signer.rs` starts the server with a key in SoftHSM 2.6.1; `ATTENUO_REQUIRE_SOFTHSM=1` makes them fail instead of skip when it is not there, and the CI job `test-pkcs11` sets it. That job's integration tests also run when only the deploying guide changes, since one of them compares the guide's commands. A module that was swapped is a copy of SoftHSM's file with bytes added at its end, which loads like the first and has another digest. Hangs, odd attributes, lost sessions, slow calls and the count of logins use the fake, which ends the login with the last session as the standard says. No test depends on two times that are close to each other: all the tests of `external_signer` passed ten times in a row beside 12 busy loops on 4 processors, and `a_restart_with_slow_sessions_costs_one_window`, which has the longest waits, twenty times. The test that initializes SoftHSM runs itself in a process with a configuration of its own, since the system's is not readable for every user; the unit tests and `tests/pkcs11_signer.rs` were run as a user with no rights to it. `scripts/check-pkcs11-build.sh` checks the tree of the default build and that the feature does not compile for musl and macOS. No hardware HSM was tried, and `scripts/live-pkcs11-smoke.sh` was run with SoftHSM only.
  16. Each mutation was applied, the tests run, and the change reverted. The unit tests are in the modules above; those marked * are in `tests/pkcs11_signer.rs`:

     | Mutation | Tests that fail |
     | --- | --- |
     | The checked file is opened again by its path for the load | `a_file_swapped_after_the_check_is_not_loaded`, `the_dynamic_loader_loads_the_checked_file` |
     | `slot_serial` or `key_id` is ignored | `the_serial_and_the_id_choose_the_key`, for each |
     | The digest is not compared | `the_opened_file_is_checked`, `a_file_swapped_after_the_check_is_not_loaded` |
     | The mode of the module's file is not checked | `the_opened_file_is_checked` |
     | Its owner is not checked | `only_root_and_the_server_may_write_the_module` |
     | The descriptor is closed after the load | `the_dynamic_loader_loads_the_checked_file`, `another_module_needs_a_restart` |
     | The descriptor is kept and the try counted only after the load | `a_load_that_panics_is_a_try`, `another_module_needs_a_restart` |
     | "Already initialized" is an error | `a_module_that_is_initialized_already_is_good` |
     | A second module with another digest is loaded beside the first | `another_module_needs_a_restart` |
     | The loaded module is loaded and initialized again at a reload, or used without checking the file | `a_module_is_loaded_once_for_the_process` |
     | A load has no bound, or no most number of tries | `a_load_that_hangs_is_waited_for_once`; `another_module_needs_a_restart` |
     | Standard 3: a key of another type, an extractable one, one that is not sensitive or may not sign is taken; a missing attribute is read as good; `CKA_ALWAYS_AUTHENTICATE` is not looked at | `a_key_that_can_leave_the_hsm_is_refused`, for each |
     | The size of an attribute is not asked for before its value, or not after it | `an_attribute_that_is_withheld_is_not_read_as_false`, for each |
     | The first of several keys is taken | `exactly_one_private_key_must_match` |
     | The first of several tokens is taken, or the serial number is not compared | `exactly_one_token_must_match` |
     | Another curve, a point of another length or a weak key is taken | `the_public_key_has_known_forms_only`, for each |
     | The public key object of another `CKA_ID` is taken | `the_public_key_is_the_private_keys_own` |
     | A public key that shows only before the login is not found | `a_public_key_seen_only_before_the_login_is_used` |
     | A refused PIN is not remembered | `a_wrong_pin_is_tried_once`, `a_wrong_pin_is_tried_once_across_reloads` |
     | It is remembered by the signer and not by the process | `a_wrong_pin_is_tried_once_across_reloads` |
     | Logins go on after "locked" | `a_locked_pin_stops_every_login` |
     | The last try of the token is used | `the_last_try_is_not_used_up` |
     | An unclear answer does not count as a refusal, or "already logged in" counts as a PIN that was taken | `an_unclear_answer_is_not_followed_by_another_try`, for each |
     | Unclear answers for a PIN that worked have no bound | `unclear_answers_for_a_good_pin_are_bounded`, `unclear_logins_are_bounded_for_every_class_and_thread` |
     | There is no pause between them | the same two, `a_login_that_panics_is_an_unclear_answer` |
     | A good login does not set the count back | `unclear_answers_for_a_good_pin_are_bounded` |
     | Another PIN waits for the pause too | `a_new_pin_does_not_wait_for_the_old_one` |
     | A refusal of another PIN clears the count and the pause of the one that worked, or that it worked; a good login of another clears the pause, or leaves the first one its three tries | `another_pin_does_not_give_the_old_one_more_tries`, for each |
     | The session is not asked again just before the PIN is sent | `a_token_is_logged_in_to_once` |
     | A PIN that never worked gets the three tries | `an_unclear_answer_is_not_followed_by_another_try` |
     | An outage before the login counts as an unclear answer | `a_token_that_does_not_answer_is_sent_no_pin` |
     | A panic in `C_Login` does not count | `a_login_that_panics_is_an_unclear_answer` |
     | One of the codes that refuse a PIN is read as "not looked at", or as an unclear answer | `a_wrong_pin_is_tried_once`, for each |
     | The wait for the PIN's file has no bound, or the file is read twice at a time | `a_pin_file_that_hangs_is_read_once`, for each |
     | It does not end with the signature's time | `the_file_is_waited_for_as_long_as_the_signature_has` |
     | "Already logged in" or "not looked at" clears the count of unclear answers of the same PIN | `an_answer_that_says_nothing_of_a_pin_keeps_its_count`, for each |
     | A second login is tried while one hangs | `a_start_with_a_module_that_hangs_ends` |
     | Standard 8: the PIN is in `Debug`, or its file may be open to others | `the_pin_file_is_private_and_holds_one_pin`, for each |
     | The core asks again after a refusal though the file holds the same PIN | `only_another_pin_is_worth_another_call` |
     | There is no bound for lost threads | `a_module_that_hangs_takes_a_bounded_number_of_threads`, `a_module_that_hangs_is_given_up_and_bounded`, `work_that_takes_too_long_counts_by_itself` |
     | Each signer counts its own lost threads | `a_module_that_hangs_is_given_up_and_bounded`, `closing_sessions_holds_nobody` |
     | No new thread is started after a call was given up | `room_for_threads_is_used_at_once` |
     | A thread that takes something has no other started for the rest | `a_restart_of_the_hsm_fails_no_signature`, `a_pool_has_two_threads_more_than_sessions` |
     | Another pool is not told when the eighth thread is lost, or when one is back | `every_pool_hears_of_a_lost_thread`, for each |
     | Only one free thread is woken when threads are lost or back | `as_many_threads_are_woken_as_can_do_something` |
     | A refused call takes the oldest one out of the queue, or a call given up while no thread is left for it says "behind" | `a_refused_call_leaves_the_others_in_the_line`, for each |
     | Threads that close their sessions count as lost at once, or never | `closing_sessions_holds_nobody`, `closing_is_no_hang_while_it_goes_on`, for each |
     | They count as lost 100,000 times later | `closing_that_takes_its_time_is_a_hang` |
     | The other pools are not told that one closed its session | `closing_is_no_hang_while_it_goes_on` |
     | The pools that are gone stay in the list of those that are told | `pools_come_and_go` |
     | Every pool has the same number, so that the work of one hides that of another | `what_hangs_in_one_pool_is_counted_apart_from_another` |
     | One that closed its session gives the others no more time | `closing_is_no_hang_while_it_goes_on`, `closing_that_takes_its_time_is_a_hang` |
     | Calls that no thread will take are left in the queue, after a call was given up or after a test hung | `nobody_waits_for_a_thread_that_never_comes`, `neither_tokens_nor_an_opening_take_the_last_thread`; `a_test_that_hangs_strands_no_call` |
     | A thread is started for each call, also when one is free | `sessions_are_opened_as_they_are_needed_up_to_the_most` |
     | A signer has more threads than sessions and two, or keeps all that come back | `a_pool_has_two_threads_more_than_sessions`; `a_module_that_hangs_takes_a_bounded_number_of_threads` |
     | The tokens' calls are taken first | `the_audit_log_goes_first`, `a_session_is_kept_for_the_audit_log` |
     | The tokens may hold every session | `a_session_is_kept_for_the_audit_log`, `signatures_run_side_by_side_up_to_max_sessions` |
     | They may hold the last live thread when no new one is started | `every_pool_hears_of_a_lost_thread` |
     | They take the last session after another one hung; or they wait although only a restart took the others; or dead sessions count for their share | `tokens_leave_a_session_that_works`, for each |
     | The last thread opens a session while one could sign on it | `neither_tokens_nor_an_opening_take_the_last_thread` |
     | The class of a signature does not reach the queue | `token_load_does_not_hold_up_the_audit_log` |
     | A call is made however little time it has left | `token_load_does_not_hold_up_the_audit_log`, `a_call_without_the_time_for_it_is_not_made` |
     | The time a call must have left does not follow the last ones, or the one that was given up, or has no least or no most | `the_time_a_call_needs_follows_the_last_calls`, for each |
     | A call that did not wait is held to that rule, or is made with no time left at all | `a_call_without_the_time_for_it_is_not_made`, for each |
     | A call that others overtook, or that is more than tokens may have, or whose session was gone when a thread looked does not count as one that waited | `a_call_that_is_overtaken_waited`; `a_call_that_a_thread_could_not_take_waited` |
     | The first session of a start is held to that rule too | `token_load_does_not_hold_up_the_audit_log`, `a_call_without_the_time_for_it_is_not_made` |
     | A call that nobody waits for is made all the same | `a_call_that_nobody_waits_for_is_not_made` |
     | A signature that was behind opens the window, or counts as a timeout, or hides the failure of the attempt before it | `a_signature_that_came_too_late_opens_no_window`, for each |
     | The queue drops the attempt after a PIN was read again, and the refusal before it is not the answer | `what_failed_first_is_the_answer_when_the_queue_drops_the_retry` |
     | The first failure is the answer and not the last, after a failure that may pass or after a refusal | `the_last_failure_is_the_answer_when_the_queue_drops_the_retry`, for each |
     | An attempt ends only when the core stops waiting | `an_attempt_ends_before_the_core_gives_it_up` |
     | A call that was given up is answered when it comes back | `a_late_thread_answers_nobody` |
     | The queue has no bound | `nobody_waits_for_a_thread_that_never_comes` |
     | More sessions than `max_sessions` | `signatures_run_side_by_side_up_to_max_sessions`, `a_restart_of_the_hsm_fails_no_signature` |
     | A panic in a call ends its thread | `a_panic_ends_the_call_and_not_the_thread` |
     | A panic while a session is opened ends its thread | `a_panic_while_a_session_is_opened_is_an_answer` |
     | Standard 6: a signature waits longer than `timeout_ms` | `a_module_that_hangs_is_given_up_and_bounded` |
     | The first session, login and search have no bound | `a_start_with_a_module_that_hangs_ends` |
     | A lost session is not opened again | `a_lost_session_is_opened_again_with_one_login` |
     | A session in which a signature failed is used again without a test | `a_failure_for_good_doubts_no_other_session`, `a_failed_signature_costs_no_login` |
     | The attempt after a lost session takes no slot of the limiter | `the_signature_after_a_lost_session_is_an_attempt`, `the_tests_and_the_opening_of_sessions_take_no_slot` (`moved_key_tests.rs`) |
     | The signer has a limiter of its own | `one_limiter_holds_over_a_move_to_an_hsm_and_back` and the three other tests for an HSM in `moved_key_tests.rs` |
     | It signs its self-test as any token; or its share has the name of the key at the HSM | `one_limiter_holds_over_a_move_to_an_hsm_and_back`, `the_audit_log_keeps_its_part_with_the_key_in_an_hsm`, for each |
     | It has no share when the section sets no limit | `one_limiter_holds_over_a_move_to_an_hsm_and_back` |
     | The time to wait for the slots of its self-test begins before the module is loaded | `a_module_that_loads_slowly_leaves_the_time_to_wait_for_a_slot` |
     | A start or a keys reload takes no limit from `[issuer.pkcs11]` | the four tests for an HSM in `moved_key_tests.rs` |
     | The other sessions are not doubted after a failure that may pass | `a_restart_is_known_after_three_tests`, `a_restart_with_slow_sessions_costs_one_window` |
     | A failure for good doubts them too | `a_failure_for_good_doubts_no_other_session` |
     | The session that failed is not the first to be tested; or several tests run at a time | `one_bad_answer_costs_one_test`, `a_token_that_always_fails_leaves_the_audit_log_alone`, for each |
     | A good answer ends only its own session's doubt; or ends it although its signature began before the failure | `a_good_signature_ends_the_doubt`, for each |
     | A good answer speaks for older sessions after a bad test; or for those that were doubted when its own was opened | `a_younger_session_does_not_speak_for_the_older_ones`, for each |
     | Two bad tests say nothing of the other sessions; or one is enough | `a_restart_is_known_after_three_tests`; `a_session_that_is_stuck_is_replaced_alone` |
     | The others stay dead when a dead one signs | `a_dead_session_that_signs_is_not_dead` |
     | The test's signature is not verified | `a_test_signature_must_verify` |
     | A new session is not tested | `a_login_the_module_only_believes_in_ends`, `a_failed_signature_costs_no_login` |
     | A signature takes any session at once; or waits for a good one to its end | `a_call_waits_for_a_good_session_and_takes_any_at_last`, for each |
     | One that found no session that works says "behind" | `a_signature_without_time_is_not_asked_for` |
     | No spare session | `one_more_session_is_there_than_is_used`, `a_session_is_kept_for_the_audit_log` |
     | Any number of sessions is opened at a time; or two while none works; or one that still closes does not count | `a_restart_is_known_after_three_tests`, for each |
     | Sessions are opened again and again: with no pause while others sign, without anybody who waits while none does, or beyond what the HSM gives | `a_session_that_cannot_be_opened_is_asked_for_later`, for each |
     | No pause after an opening that failed while none works | `an_hsm_that_is_away_is_not_flooded`, `a_busy_session_does_not_make_the_others_open_faster`, `a_session_that_cannot_be_opened_is_asked_for_later` |
     | No thread wakes when that pause is over | `an_hsm_that_is_away_is_not_flooded`, `a_session_that_cannot_be_opened_is_an_answer` |
     | The pause is shorter than 100 ms | `a_session_that_cannot_be_opened_is_asked_for_later`, `an_hsm_that_is_away_is_not_flooded` |
     | Another PIN waits for that pause too | `a_new_pin_is_taken_up_within_one_signature_at_a_short_timeout`, `a_session_that_cannot_be_opened_is_asked_for_later` |
     | A refusal that nobody heard is not told, or counts as told when nobody waited | `a_new_pin_is_taken_up_within_one_signature_at_a_short_timeout`, `a_refusal_that_nobody_heard_is_the_answer_for_the_next_call`, for each |
     | It is told more than once, or a failure that may pass is told so too | `a_refusal_that_nobody_heard_is_the_answer_for_the_next_call`, for each |
     | It is told while another session may work, or one is being opened, or the pause is over | `a_refusal_is_the_answer_once_no_session_may_work`, for each |
     | Every such failure is a warning; or one kind hides another; or a key that was replaced is not named; or a hang, of a call or between the calls, is not said | `the_log_says_what_is_wrong_with_the_sessions`, for each |
     | The line that names a replaced key has the throttle of its kind | `the_log_names_a_replaced_key_once_no_session_signs`, `the_log_says_what_is_wrong_with_the_sessions` |
     | A wrong signature counts as a good one; or doubts the other sessions | `a_wrong_signature_doubts_its_own_session_alone`, `a_failure_of_one_session_holds_up_no_other`, for each; the first also `a_session_that_signs_wrong_is_replaced_alone` |
     | A second wrong signature does not end its session; or the first does | `a_session_that_signs_only_its_test_well_is_replaced`; `a_wrong_signature_doubts_its_own_session_alone` |
     | A wrong signature that comes back after its call was given up counts as a good one | `a_late_wrong_signature_has_its_session_tested` |
     | The length of a message with a wrong signature counts as one that can be signed | `a_session_that_signs_only_its_test_well_is_replaced` |
     | Another signer of the module is not told of a lost login, when the module says so or when all sessions are closed for it; or does not doubt its sessions; or does not close them when none works | `a_lost_login_is_found_for_every_signer`, for each |
     | It goes on looking after one of its sessions was good | `a_login_that_another_signer_lost_is_looked_for` |
     | It stops looking for a good signature that began before it was told; or a last test that hangs closes no session | `a_login_that_another_signer_lost_is_looked_for`, for each |
     | The other signers are told although this one has a good session | `a_login_that_a_session_still_has_is_not_called_lost` |
     | An opening from before ends the closing of all sessions when it fails | `an_opening_from_before_does_not_end_the_reset` |
     | A test that hangs is no bad one | `a_test_that_hangs_is_a_bad_one` |
     | A bad test that comes too late is a good one | `a_late_bad_test_is_no_good_one` |
     | A session whose closing hangs keeps its place, one that was replaced or one closed for a new login | `sessions_that_never_close_do_not_end_the_opening`, for each |
     | Those who wait are not told why none could be opened | `a_new_session_takes_the_place_of_the_old_one`, `a_panic_while_a_session_is_opened_is_an_answer` |
     | An opening or a test that hangs is never given up | `what_nobody_waits_for_is_given_up_too`, for each |
     | A session that comes late is kept beyond `max_sessions` | `what_is_late_is_kept_when_there_is_room` |
     | The start does not warn of a slow session, or counts what only the first one does | `a_start_says_what_a_session_takes`, for each |
     | A dead session is closed before the new one is open | `a_failed_signature_costs_no_login` |
     | A login that is lost closes no session: the module says so in its answer to the test, or hides the key | `a_login_the_module_only_believes_in_ends`, for each |
     | One that is lost without a word is never given up; or at the first failure, for a refusal, or while a session signs | `a_restart_with_slow_sessions_costs_one_window`; `a_login_that_is_lost_ends_with_the_last_session`, for each |
     | The next session is opened before all are closed | `a_login_that_is_lost_ends_with_the_last_session`, `a_login_the_module_only_believes_in_ends` |
     | A key that is gone counts as a lost login right after a login | `a_key_that_is_gone_is_no_lost_login` |
     | "No session free" is not followed by another try without a dead session | `a_new_session_takes_the_place_of_the_old_one`, `a_dead_session_makes_room` |
     | One of the codes that may pass makes no sense instead of being asked again | `each_code_has_the_kind_that_says_what_to_do`, `a_restart_of_the_hsm_fails_no_signature`, for each |
     | An answer that broke a rule of `cryptoki` is asked for again | `a_module_that_lies_is_an_error` |
     | The self-test does not ask for equal signatures | `the_hsm_signs_for_the_issuer` |
     | `max_message_bytes` is not passed on | `a_message_over_the_limit_is_not_asked_for` |
     | A refusal for the size of a message has its session tested, or doubts the others | `a_message_that_is_too_long_says_nothing_of_a_session`, `a_message_the_hsm_refuses_for_its_size_holds_up_nobody`, for each |
     | Bad data or a bad argument is never such a refusal; or always, whatever the message's length; or before the first signature | `a_long_message_called_bad_data_is_too_long`, for each; the first two also `a_message_the_hsm_refuses_for_its_size_holds_up_nobody` |
     | The length of a signed message is not remembered | `a_message_the_hsm_refuses_for_its_size_holds_up_nobody` |
     | A module that leaves the operation open after such a refusal is not known after the first time; or the other sessions with such a message are not taken to be stuck | `a_module_that_sticks_on_a_long_message_is_known_after_the_first`, for each |
     | Tokens take the last session of such a module | `tokens_leave_a_session_that_works` |
     | Standard 1: the core takes a signature that does not verify | `a_signature_that_does_not_verify_is_refused` |
     | Standard 2: a `kid` that `expected_kids` does not list signs | `only_an_expected_key_is_used`, `a_start_is_refused_for_what_is_wrong` * |
     | A start that cannot read the key does not say whether it may later | `a_key_that_is_not_read_says_whether_it_may_be_later` |
     | `mechanism` or `token_signing` has a default, or takes a value that is not built | `the_mechanism_and_what_signs_tokens_are_stated`, for each |
     | Two sources of the key are accepted | `the_hsm_is_the_only_source_of_the_key` |
     | Tenancy is accepted at a start, or at a reload | `not_with_tenancy`; `a_reload_to_google_or_an_hsm_is_refused_with_tenancy` (`routes/keys.rs`) |
     | The environment sets a key of the section | `hsm_keys_are_refused_even_when_the_file_has_the_section` (`config/overrides.rs`) |
     | The keys of the audit log are not looked for at a start or a reload | `a_reload_rotates_the_key_and_refuses_another_module` * |
     | The rollback check of a takeover reads the key without asking whether tenancy refuses its section | `the_issuer_keys_are_not_read_again_from_a_source_that_tenancy_refuses` (`tenancy/cluster_tests.rs`) |
     | "Too many" from Vault or Google counts as dropped from a queue of the server's own | `a_vault_that_is_asked_too_often_is_not_asked_again` (`tests/vault_signer.rs`), `a_used_up_quota_is_not_asked_again` (`tests/gcp_kms_signer.rs`) |
     | The messages name `[issuer.vault]` | `a_message_names_the_section_in_use` |
     | A change of the section asks for a restart, or is not among the key sources a reload compares | `a_change_of_the_section_is_for_a_keys_reload`, for each |
     | An agents reload does not warn that it differs | `an_agents_reload_says_when_an_external_signer_differs` (`tests/admin_keys_reload.rs`) |
     | The report of the files on disk does not say that the key is unchecked | `on_disk_a_key_of_an_external_signer_is_unchecked` (`cluster_status.rs`), `with_the_key_in_an_hsm_a_report_does_not_ask_for_it` (`tests/cluster_postgres.rs`) |
     | It passes over a file with two sources of the key, or with an HSM's key and tenancy on | `on_disk_a_key_of_an_external_signer_is_unchecked`; `a_reload_to_google_or_an_hsm_is_refused_with_tenancy` (`routes/keys.rs`) |
     | It gives no keys to check the digests in force with | `with_the_key_in_an_hsm_a_report_does_not_ask_for_it` |
     | A tenant's file names an HSM as if it were a lifetime | `a_tenant_file_naming_a_key_location_is_refused` (`tenancy/registry_tests.rs`) |
     | A build without the feature makes a key instead of refusing | `a_build_without_the_feature_says_which_one_is_missing` |
     | The default build has the feature; or the feature compiles for macOS, or for a static build | `scripts/check-pkcs11-build.sh`, for each |

- **10b, not built.** Each of these is refused by 10a with a message that says so:
  - `token_signing = "delegated"`, once steps 3b and 3c (the delegated keys in the store and the server) and PR 4 (the audit-only list of old keys) are there. The certificate is an audit signature, so the backend needs no change.
  - An audit key of its own (`audit_key`, PR 4): a second key of the same token, which can share the module, the login and the count of lost threads.
  - `[tenancy.pkcs11.tenants.<tenant>]`, with the limiter that the tenants share (PR 9a). Workers have to be shared too: `max_sessions` for each tenant would pass what an HSM allows.
  - AWS CloudHSM (`mechanism = "cloudhsm_eddsa"`). Needed first: the number of `CKM_CLOUDHSM_EDDSA` from AWS's own header, and how CloudHSM gives the key type, the curve and the point of an Ed25519 key, since the rules for the key here take only the forms of PKCS#11 3.0. Then the limit of 16,000 bytes, and a run against a cluster.
  - `secret_material_path`, if an HSM is found that does not sign deterministically.

### PR 11. Cache approval tokens

- **Scope.** A granted approval's token is signed once and kept with the approval until its expiry, so polling (`GET /approvals/{id}`) does not sign again (ADR-0035 follow-up 8). Needed for direct mode (Vault, GCP direct, PKCS#11 direct), where each poll is a KMS call; with delegated keys it saves only local CPU.
- **Tests.** Two polls sign once; a key reload signs again; a revoked or expired approval shows no token.
- **Mutations.** Serve a cached token after a key reload.
- **Must not break.** The approval token's bytes and lifetime.
- **As built.** `crates/attenuo-server/src/approval_tokens.rs` (`ApprovalTokens`), asked by `approval_body` in `routes/approvals.rs`, the one place that shows a token (the grant's answer and both `GET`s; the list never carries one). No schema change and no setting.
  1. The approval is read from the store on every request, and the caller, a hold, the state and the expiry are checked as before. Only then is a kept token looked up. So what is kept decides nothing about who may see a token.
  2. An entry holds the token, its `exp` and a digest of all it was signed from: the generation of the keys in force, the signing `kid`, `iss`, `aud` and every field of the grant. It is used only when the digest is the same and `exp` has not passed. Every keys reload starts a new generation, so the token is signed again after one, also when the key stays the same.
  3. Each tenant's state has its own `ApprovalTokens`. A state built again (after a change of the tenant's file or keys) starts with none.
  4. At most 1,024 tokens are kept for one tenant. Expired ones are dropped when a new one is kept. If that is not enough, the one that expires first goes, and is signed again if it is asked for.
  5. **Limits.** Tokens are kept in the memory of one process. In a cluster each node may sign a token once, and so does a node after a restart. The lock is not held while signing, so requests that find no token at the same moment may each sign; later ones share the first token. The grant's own answer signs the token, so polls normally find it. The token is the same bytes on every node, since Ed25519 signatures are deterministic.
  6. While the external signer is down, an approval whose token was signed before still shows it. One whose token was not signed is shown without it, as before. `tests/vault_signer.rs` had to change for this: its test expected no token after Vault went down, for an approval already shown with one.
  7. Mutations, each applied and reverted:

     | Mutation | Test that fails |
     | --- | --- |
     | Serve a kept token after a keys reload (no generation and no `kid` in the digest) | `a_token_signed_before_a_key_reload_is_not_served`, `a_granted_approval_shown_again_is_not_signed_again` |
     | Leave the generation out of the digest, keep the `kid` | `a_token_signed_before_a_key_reload_is_not_served` |
     | Skip the state check before a kept token is looked up | `a_kept_token_is_not_shown_once_the_approval_is_not_live` |
     | Skip the check of a hold | `a_kept_token_is_not_shown_once_the_approval_is_not_live` |
     | Serve a kept token past its `exp` | `a_kept_token_is_not_served_past_its_exp` |
     | One map for all tenants, by approval id alone | `a_kept_token_is_never_shown_to_another_tenant` |
     | Look up by approval id alone, in each tenant's own map | `any_other_input_signs_again` |
     | Drop nothing when full | `the_kept_tokens_are_bounded` |
     | Keep nothing | `a_token_is_signed_once_and_is_the_token_the_issuer_makes`, `a_granted_approval_shown_again_is_not_signed_again`, `an_approval_token_is_signed_by_vault` |

### PR 12. Docs, runbooks and the live runs

- **Scope.** The deploying guide gets one part per backend: key creation, the minimal key policy or IAM binding (with source restrictions), credentials, the `kid` pipeline, and three runbooks: file key to KMS (public key through `previous_key_paths` first, kept while the audit log needs it), back to a file key (what the guard of PR 4 refuses and how to satisfy it), and AWS rotation (new key, pin, reload, swap, public key to the audit-only list of PR 4, then disable). Capacity: quota, limiter settings, the measured latency and the cost table. The threat model's signer section. Each live script run once; the ADR's section 10 updated.
- **Tests.** `check-links.py`, `check-public-hygiene.py`.
- **Must not break.** The docs build.

### PR 13. Tokens signed directly by the key service, with ES256. Security review.

- **Scope.** Opt-in: `token_signing = "direct"` on AWS KMS with an `ECC_NIST_P256` key for tokens, for organisations that allow no token key outside the KMS or an HSM. The design and the split into steps 13a to 13e are in [ADR-0047](../decisions/0047-tokens-signed-with-es256.md): verifiers first, then the issuer, then AWS, then PKCS#11 and Google Cloud KMS, and last the audit chain, which Azure and Google's HSM keys need. The audit chain stays Ed25519 on AWS.
- **Why last.** A second algorithm touches the server, the proxy, both SDKs and `ou_sig`. The backends of PR 6, PR 8 and PR 10 can be used without it.
- **Until then.** AWS CloudHSM through step 10b is the one route on AWS with no token key outside an HSM, in non-FIPS mode only. Step 10a refuses it, so until one of the two is built there is none.
- **Must not break.** A verifier that knows only Ed25519 refuses an ES256 token and does not guess. A server with an Ed25519 key issues the same bytes as before.
- **As built (13a).** The verifiers accept ES256; no server signs with a P-256 key, publishes one or has a setting for one. ADR-0047 records [the points the ADR left open](../decisions/0047-tokens-signed-with-es256.md#step-13a-as-built-2026-12-23).
  1. `attenuo-token`: `src/verifying_key.rs` has `VerifyingKey`, an Ed25519 or a P-256 key, whose kind gives its `KeyAlgorithm`. `Verifier` holds these. The issuer's own `PublicKey` stays an Ed25519 key, so the signing side, `delegation.rs`, `detached.rs` and the audit chain are as they were. 13b has to widen `ExternalSigner::public_key`, `Issuer` and `previous_key_paths`.
  2. The verifier takes a token apart itself (`jose::CompactJws`) and no longer goes through `jsonwebtoken`, whose list of accepted algorithms belongs to the verifier and not to the key. The HTTP codes are the same; a few refusals have another variant of `TokenError` than before (for example, a token without a `kid` whose `alg` is `ES256` is `InvalidSignature` where only Ed25519 keys are trusted). One thing is looser: a header member that is not read (`jwk`, `x5c` and the like) may now hold anything, where the library refused some malformed ones.
  3. `ring` checks a P-256 point when it uses it and has no call that only checks. So reading such a key runs one key agreement with a throwaway key and drops the result. (`aws-lc-rs`, which took its place on 2026-12-25, has such a call.)
  4. One reader of a JWKS for tokens: `Verifier::from_jwks`, used by the CLI. The server and the proxy verify with the keys the server holds and read no JWKS of attenuo's own. `CheckpointKeys::from_jwks` (audit chain) already skips every key that is not Ed25519 and is unchanged.
  5. The SDKs have the rules in one file each, `_jws.py` and `jws.ts`, with no new dependency: `cryptography` and WebCrypto both have P-256.
  6. Test files: `testdata/es256-tokens`, with good and bad tokens of both kinds and the ECDSA vectors of Project Wycheproof. The Rust test `write_token_vectors` writes the tokens with keys it makes and throws away. `Es256Key` in the `testing` feature signs; 13b can build its in-memory signer on it.
  7. Fuzz targets: `token_header`, which works out from the header alone whether a token is good, and `jwks_reader`.
  8. The strict reader for DER is part of 13b. Until then a DER signature in a token is refused for its length.

  Each check was taken out once by hand. The case or test named failed, in each language given. Cases are those of `testdata/es256-tokens/tokens.json`, which the tests `the_shared_tokens_get_their_verdicts` (Rust), `test_a_shared_token_gets_its_verdict` (Python) and `the shared tokens` (TypeScript) go through:

  | Taken out | What failed | Where |
  | --- | --- | --- |
  | The `alg` of the key that `kid` names is not compared | the kid of the key of the other algorithm | all three |
  | Without a `kid`, every key is tried whatever its kind | no key of its algorithm in the JWKS, and no kid | all three |
  | An unknown `kid` falls back to the other keys | a kid no key has | all three |
  | Without a `kid`, only the first key is tried | without a kid, JWKS: two of each, the signing ones last | both SDKs |
  | The higher `S` passes | ES256, the higher S; also `the_wycheproof_signatures_get_their_verdicts` | all three |
  | The length of the signature is not compared | Python: ES256, a zero between R and S; TypeScript: no signature (its library checks the length too, so only the reason changes) | both SDKs (in Rust `ring` checks it) |
  | Loose base64url in the signature | a signature with padding; with an unused bit set | all three |
  | Loose base64url in the header, in the payload | a header with an unused bit set; a payload with an unused bit set | all three |
  | `alg` of a JWK is not read | P-256 key: alg EdDSA | all three |
  | `use` of a JWK is not read | P-256 key: for encryption | all three |
  | The length of a coordinate is not compared | Rust and Python: Ed25519 key: x of 31 bytes; TypeScript: P-256 key: x of 33 bytes and y of 31 | all three |
  | Loose base64url in a coordinate | P-256 key: x with an unused bit set | all three |
  | The point is not checked to be on the curve | P-256 key: a point off the curve | Rust (in the SDKs the library cannot load such a key) |
  | A coordinate at or above the prime is taken | P-256 key: y of a point with the prime added | Python (`ring` and WebCrypto refuse it) |
  | A token with more than three parts is taken | a fourth part | all three |
  | A key goes by the `kid` computed from it, not by the one listed | a kid the issuer chose | Rust |
  | A weak Ed25519 key is taken | Ed25519 key: a key of small order | all three |
  | Of two keys with one `kid` the last is used | one kid for two keys | all three |
  | A key that cannot be used stops the reader | P-256 key: alg EdDSA, and then a good one with the same kid | all three |
  | A key of another kind stops the reader | the test `a_jwk_is_a_key_or_skipped_or_says_what_is_wrong` | Rust |
  | `ou_sig` is checked with another key than `ou_kid` names; loose base64url in it | the test `ou_sig_is_held_to_its_key_and_its_one_form` | Rust (the SDKs do not check `ou_sig`) |
  | `crit` is not refused | the test `a_header_needs_one_alg_and_no_crit` | Rust (the SDKs say that they do not check it) |
  | `algorithms` is not applied; not checked | the tests `test_algorithms_narrows_what_is_accepted` and `test_algorithms_must_name_one_of_the_two`, and their TypeScript twins | both SDKs |
  | A `kid` that is not a string is let through | the tests `test_a_header_member_of_another_type_is_refused` and `refuses a header member of another type` | both SDKs |
