# Cloud KMS and HSM signers: plan

- Status: proposed, with [ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md). Nothing here is built.
- Date: 2026-12-09. Base: `main` at a5861082.
- Shape: AWS KMS, Google Cloud KMS and PKCS#11 hold the Ed25519 issuer key behind the ADR-0035 `ExternalSigner`; a backend-neutral core holds the rules Vault has today; hand-written HTTP clients, no SDK; credentials from workload identity, refreshed in the background.
- Builds on: [ADR-0035](../decisions/0035-external-signer.md) and its Vault backend, [ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) for tenant keys.

Section 1 lists what the work touches, read from the code. Section 2 lists the rules every PR keeps. Section 3 is the plan. The reasons are in the ADR. The plan assumes the ADR's recommended answer to each open question; a different answer to question 1 changes PR 4, to question 4 changes PR 8.

## 1. Inventory

| What | Where today | Becomes |
|---|---|---|
| Signer trait, error kinds | `attenuo-token/src/signer.rs` | Unchanged trait; `SignerErrorKind::Throttled` added (PR 2) |
| Signature check before use | `IssuerKey::sign_raw_by` (`signer.rs`) | Unchanged |
| Runner, fail-fast, wait bound, pins, metrics | `attenuo-server/src/vault_signer.rs` | `external_signer/core.rs`, generic over a backend (PR 2) |
| Vault calls | `vault_signer.rs` (`read_key`, `sign_once`, `parse_key`, `parse_signature`) | `external_signer/vault.rs` (PR 2) |
| External issuer at start, audit `kid` check | `state.rs` (`external_issuer`, `check_external_audit_kids`, `check_key_source`) | Take any backend (PR 2), each backend's section (PR 4 to PR 8) |
| Keys reload | `issuer_keys.rs` (`IssuerKeys`, `KeyPaths`) | Reconnects any backend (PR 2) |
| SigV4 | `sink.rs` (`sigv4_authorization`, `SigV4Request`, `S3Credentials`) | `cloud/aws/sigv4.rs`, shared (PR 3) |
| AWS credentials | static, read once (`S3Deliver::from_config`) | `cloud/aws/creds.rs`: `web_identity`, `container`, `static`, refreshed (PR 3) |
| Tenant keys | `tenancy/keys.rs`, `config/tenancy.rs` (`[tenancy.vault]`) | Also `[tenancy.aws_kms]`, `[tenancy.gcp_kms]`, `[tenancy.pkcs11]` (PR 7, PR 8) |
| `/readyz` signer check | `routes/ops.rs` (`checks.signer`) | Plus `checks.signer_credentials` (PR 3) |
| Fakes | `tests/fake_vault/mod.rs` | Plus `tests/fake_aws_kms/`, `tests/fake_gcp_kms/` (PR 3 to PR 6) |
| Smoke scripts | `scripts/live-vault-smoke.sh` | Plus `live-aws-kms-smoke.sh`, `live-gcp-kms-smoke.sh`, `live-pkcs11-smoke.sh` |

## 2. Rules for every PR

- Independently mergeable. With no new section in the config, behaviour is unchanged and the existing suites pass without edits other than added cases. `tests/vault_signer.rs` passes unchanged after PR 2.
- A new section is refused at start until the PR that makes it work, so nothing half built is reachable.
- `Refs: ADR-0041` in each commit.
- Every new HTTP error code goes into `ERROR_CODES` and the docs table; every new metric label into the metrics guard; every new config key into `config.md` and the reference config.
- No literal that looks like a key, ARN with an account number, token or credential in tests or docs: build them at run time.
- **Mutation checks.** Each PR lists hand-made mutations and the test that fails for each. They are applied and reverted locally, never committed. The standard set, used wherever it fits:
  1. skip the check of a returned signature against the pinned public key (in the backend; the issuer's own check stays, so the backend test must catch it);
  2. accept a public key whose `kid` is not in `expected_kids`;
  3. accept a key of the wrong type or algorithm (`KeySpec`, `algorithm`, `CKK_*`);
  4. retry a `bad_signature` or a `4xx`;
  5. open the fail-fast window on a throttled answer;
  6. let the wait of one signature exceed the bound;
  7. follow a redirect, or send credentials over plain HTTP off the allowed addresses;
  8. put a credential or secret into a log line, error or `Debug` output.
- **Must not break, for all PRs.** The file key path byte for byte (the existing golden tests); the Vault suite; `scripts/live-vault-smoke.sh` and `scripts/live-minio-tls-sts-smoke.sh` where they can run; the audit signer thread's bounds (ADR-0035 amendment).
- Security-critical PRs (marked below) get their own review pass, written up under `docs/research/` and linked from `docs/status.md`, as earlier passes are.

## 3. Phased plan

```
PR 1 (measure) ---------------------------------+
PR 2 (core) --+--> PR 4 (AWS KMS) --+--> PR 7 (tenants AWS, GCP)
PR 3 (AWS creds, SigV4) --^         |
PR 2 ---------+--> PR 6 (GCP KMS) --+
PR 5 (GCP token) ----^
PR 2 --> PR 8 (PKCS#11)
PR 4, PR 6, PR 8 --> PR 9 (docs, live runs)
```

1. PR 1, PR 2, PR 3 and PR 5 can start at once.
2. PR 4 needs PR 2 and PR 3, and PR 1's number. PR 6 needs PR 2 and PR 5.
3. PR 7 needs PR 4 and PR 6. PR 8 needs PR 2.
4. PR 9 is last.

### PR 1. Measure the largest signing input

- **Scope.** A test in `attenuo-token` that builds the largest access token and approval token the config limits allow (`max_depth` 8, the largest capability sets, constraints and names the limits accept) and asserts its JWS signing input is below a constant, printed in the failure message. A line in the ADR and in the AWS section of the config reference with the measured number.
- **Tests.** The test itself; checkpoint, anchor, `ou_sig` and self-test messages asserted under 256 bytes.
- **Must not break.** Nothing; it adds a test.

### PR 2. A backend-neutral signer core; Vault moved onto it. Security review.

- **Scope.** `external_signer/core.rs` with the `Runner`, `FailFast` and `ProbeGuard`, the wait bound, retry and backoff, the generic pin rules (`pinned_versions` over a version type), the cleartext and redirect rules, the answer cap and the metrics. `external_signer/vault.rs` implements the private `Backend` trait with today's calls. `state.rs` and `issuer_keys.rs` take a `dyn ExternalSigner` built by one function per section. `SignerErrorKind::Throttled` (label `throttled`), which does not open the fail-fast window; Vault's `429` maps to it.
- **Tests.** `tests/vault_signer.rs` unchanged and green. Core unit tests with an in-memory backend: the pin rules (the existing cases, moved), the bound, the backoff range, the fail-fast window and its single probe, throttling retried within the bound and not opening the window, `max_message` refused before the call.
- **Mutations.** Standard 1, 2, 4, 5, 6.
- **Must not break.** Every Vault message, metric and refusal; `signer_requests_total` now has a `throttled` label written at zero.

### PR 3. AWS: shared SigV4 and credential sources. Security review.

- **Scope.** Move SigV4 from `sink.rs` to `cloud/aws/sigv4.rs` (the S3 sink calls it there; no change to its requests). `cloud/aws/creds.rs`: `web_identity` (STS `AssumeRoleWithWebIdentity`, a strict XML extractor of the four credential elements), `container` (the container credentials endpoint with its token file), `static` (from files, with a warning). Background refresh at two thirds of the lifetime; one synchronous refresh on a `403`. `checks.signer_credentials` on `/readyz`. `cloud/http.rs` with the client rules. Nothing uses the credentials yet outside tests.
- **Tests.** The existing AWS SigV4 vectors, moved. A fake STS and a fake container endpoint over HTTP: credentials read, refreshed before expiry, a failed refresh retried and shown on `/readyz`, an expired credential refused. The XML extractor: well-formed answers, a missing or doubled element, entities, an oversized body (refused); a fuzz target. Plain HTTP refused to any host but loopback and the two AWS link-local addresses. The session token in the signed headers.
- **Mutations.** Standard 7 and 8; accept a doubled `SecretAccessKey`; refresh on the signing path (a test that the signature does not wait for STS fails).
- **Must not break.** The S3 sink's requests byte for byte (its SigV4 tests and `checkpoint_sink.rs`).

### PR 4. `[issuer.aws_kms]`. Security review.

- **Scope.** `external_signer/aws_kms.rs`: `GetPublicKey` with the `KeySpec`, `KeyUsage`, `SigningAlgorithms` and exact SPKI checks; `Sign` with `RAW` and `ED25519_SHA_512`, the answer's `KeyId` and `SigningAlgorithm` checked; error mapping; the 4,096-byte refusal (`signer_message_too_large`, 422, a new error code). Config section, refused together with any other key source. `tests/fake_aws_kms/` (KMS JSON API, recomputing SigV4 on each request). `scripts/live-aws-kms-smoke.sh`.
- **Tests.** As `tests/vault_signer.rs` for this backend: tokens and checkpoints signed and verified through the JWKS and `audit verify`; outage, recovery, fail-fast, throttling; wrong signature, wrong `KeyId`, wrong algorithm, wrong `KeySpec`, an SPKI with extra bytes, the identity point; rotation by ARN with pins and reloads; an alias refused; every start refusal; a token over 4,096 bytes refused with nothing signed; credentials expiring mid-run.
- **Mutations.** Standard 1 to 8; skip the `KeyId` check; send `DIGEST` or `ED25519_PH_SHA_512`; drop the size check (the fake refuses over 4,096 as AWS documents, and the test expects attenuo's own error code).
- **Must not break.** The Vault suite; the reference config guard.

### PR 5. GCP: access tokens from the metadata server. Security review.

- **Scope.** `cloud/gcp/token.rs`: `metadata` source with background refresh and `/readyz` states. Plain HTTP only to `metadata.google.internal` or `169.254.169.254`, no proxy, no redirects.
- **Tests.** A fake metadata server: token read and refreshed, a missing header refused by the fake, failures shown on `/readyz`, an oversized answer refused.
- **Mutations.** Standard 7 and 8; refresh on the signing path.
- **Must not break.** Nothing outside it.

### PR 6. `[issuer.gcp_kms]`. Security review.

- **Scope.** `external_signer/gcp_kms.rs`: `getPublicKey` (algorithm, `name`, `pemCrc32c`, exact SPKI) and `asymmetricSign` (`data` and `dataCrc32c`; `verifiedDataCrc32c`, `name`, `signatureCrc32c` checked); CRC32C by hand with RFC 3720 vectors; the protection level logged and optionally pinned. `tests/fake_gcp_kms/`. `scripts/live-gcp-kms-smoke.sh`.
- **Tests.** The backend suite as in PR 4, with wrong `name`, wrong CRC (retried once, then failed), `verifiedDataCrc32c` false, a wrong algorithm, a protection level that does not match the pin.
- **Mutations.** Standard 1 to 8; skip the `name` check; ignore `verifiedDataCrc32c`.
- **Must not break.** The Vault and AWS suites.

### PR 7. Tenant keys in AWS and GCP. Security review.

- **Scope.** `[tenancy.aws_kms.tenants.<tenant>]` and `[tenancy.gcp_kms]` with `key_ring`, `key_prefix` and per-tenant pins; the platform-key collision refusal for GCP; a per-tenant cap on concurrent signer calls.
- **Tests.** Two tenants with the same agent, user and IdP names: each signs with its own key, its JWKS lists only its keys, a tenant with no pin has no keys, a tenant pinned to another tenant's `kid` is refused (`tenant_key_shared`), one tenant throttled does not fail the other's signatures beyond the shared quota.
- **Mutations.** Use the platform's key where the tenant's belongs; drop the per-tenant pin; build the GCP key path without the prefix.
- **Must not break.** `[tenancy.vault]` and `keys_directory` suites.

### PR 8. `[issuer.pkcs11]` behind the `pkcs11` feature. Security review.

- **Scope.** `external_signer/pkcs11.rs` on `cryptoki`: module path rules and `module_sha256`; key lookup with the `CKK_EC_EDWARDS`, `CKA_SIGN`, `CKA_SENSITIVE`, `CKA_EXTRACTABLE` checks; `CKM_EDDSA` without parameters; a session pool with abandoned-thread counting; PIN from a file; `[tenancy.pkcs11]`. `deny.toml` checked for the new crates. A CI job with the feature on and a software token. `scripts/live-pkcs11-smoke.sh`.
- **Tests.** Against the software token: signing and verification, a wrong module digest refused before loading, an extractable key refused, a key of another type refused, a stuck call abandoned at the bound, the PIN file rules.
- **Mutations.** Standard 1 to 3 and 6; load the module before checking its digest; accept an extractable key.
- **Must not break.** The default build has no `cryptoki`, `libloading` or new `unsafe` (a `cargo tree` check in CI).

### PR 9. Docs and the live runs

- **Scope.** The deploying guide's "Holding the signing key outside the host" gets one part per backend (key creation, the minimal IAM or key policy, credentials, the `kid` pipeline, rotation, what is logged by the provider). Capacity: the quota ceiling and the measured latency of one signature per backend. The threat model's signer section. Each live script run once against a real account; the ADR's unverified marks that the runs settle are replaced with what was seen.
- **Tests.** `check-links.py`, `check-public-hygiene.py`.
- **Must not break.** The docs build.
