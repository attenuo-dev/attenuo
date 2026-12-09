---
status: proposed
date: 2026-12-09
decision-makers: []
consulted: []
informed: []
---

# ADR-0041. Cloud KMS and HSM signers: AWS KMS and Google Cloud KMS with Ed25519 behind the ADR-0035 signer, PKCS#11 behind a build feature, no second signature algorithm yet

## Context and Problem Statement

[ADR-0035](0035-external-signer.md) made the issuer key pluggable and shipped one backend, HashiCorp Vault Transit (`[issuer.vault]`). Enterprises that run on AWS or Google Cloud, or that hold keys in a hardware security module, ask for their own key service: AWS KMS, Google Cloud KMS, and HSMs through PKCS#11. Some also ask for Azure Key Vault.

Which of these can hold attenuo's key, how they plug into the existing signer, how attenuo authenticates to them without a long-lived secret, and what changes for tenants, HA, testing and the threat model?

### What exists today (read from the code)

- **One key signs everything.** The issuer key signs access tokens (JWS, `alg` `EdDSA`: `Header::new(Algorithm::EdDSA)` in `crates/attenuo-token/src/issuer.rs`), the originating-user signature `ou_sig`, approval tokens, audit checkpoints and prune anchors. The "audit chain key" is this same key: `Checkpoint::sign` goes through the issuer's `DetachedSigner`. There is no separate audit key, and this ADR does not add one.
- **The signer trait.** `ExternalSigner` in `crates/attenuo-token/src/signer.rs`: `backend()`, `public_key() -> [u8; 32]`, `sign(message)`, and `sign_by(message, deadline)`. It is synchronous; the server calls it from blocking threads. `IssuerKey::sign_raw_by` checks every signature a backend returns against the public key with `ring` before it is used, so a wrong signature is `TokenError::Signer`, never a token. `SignerErrorKind` has five kinds (`unavailable`, `timeout`, `denied`, `bad_response`, `bad_signature`).
- **The Vault backend.** `crates/attenuo-server/src/vault_signer.rs` (about 1,570 lines). It holds, mixed with the Vault calls, everything a second backend needs too: the `Runner` (a thread with its own single-thread tokio runtime, so a synchronous `sign` works from any thread), the fail-fast window (`FailFast`, `ProbeGuard`, 2 s), the bound on one signature (`MAX_WAIT_MS` 2,500, equal to `attenuo_audit::SIGNING_BUDGET`), the pin rules (`pinned_versions`: `expected_kids` required, the signing version's `kid` must be listed, unlisted versions left out of the JWKS), the weak-key refusal, cleartext only to a literal loopback address, no redirects, a 256 KiB answer cap, and the metrics (`signer_requests_total{result}`, `signer_request_duration_seconds`, `signer_fail_fast_total`).
- **Startup and reload.** `external_issuer` in `crates/attenuo-server/src/state.rs` connects, trusts the other pinned versions, and runs `Issuer::self_test` (two signatures of a reserved message, both checked, and equal). `check_external_audit_kids` refuses a start when the audit log holds checkpoints signed by a `kid` that is no longer trusted. `POST /admin/keys/reload` connects again and swaps keys in one snapshot (`crates/attenuo-server/src/issuer_keys.rs`).
- **Secret material.** With an external key, the DPoP nonce key and the subject digest key come from one signature of a reserved context made at start (ADR-0035, "DPoP nonces and subject digests"). That needs a deterministic signature scheme. Ed25519 is deterministic.
- **The fake and the tests.** `crates/attenuo-server/tests/fake_vault/mod.rs` (a real HTTP and HTTPS server in the test tree) and `crates/attenuo-server/tests/vault_signer.rs`. `scripts/live-vault-smoke.sh` runs against `vault server -dev` and skips when no binary is found.
- **Tenants.** With tenancy on, each tenant's key is `<key_prefix><tenant>` in Vault, reached with the connection of `[issuer.vault]` and pinned per tenant in `[tenancy.vault.tenants.<tenant>]` (`crates/attenuo-server/src/config/tenancy.rs`, `crates/attenuo-server/src/tenancy/keys.rs`, [ADR-0039](0039-multi-tenancy-and-console-sso.md)).
- **AWS request signing already exists.** The S3 checkpoint sink signs its `PUT`s with AWS Signature Version 4 written by hand on `ring` HMAC and `sha2` (`sigv4_authorization`, `SigV4Request` in `crates/attenuo-server/src/sink.rs`), with tests against AWS's published GET and PUT examples. Its credentials are static (config or `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`), read once, and nothing refreshes them (`S3Deliver::new`). No AWS or Google SDK is in `Cargo.lock`.
- **Dependencies.** `reqwest` 0.12 with rustls, `rustls` 0.23, `ring` 0.17, `sha2`, `hmac`, `zeroize`, `x509-parser` and `der-parser` are in the tree. `deny.toml` bans `openssl`, `openssl-sys` and `native-tls`. There is no XML parser, no CRC32C crate and no PKCS#11 or `libloading` crate.
- **Throughput.** [Capacity](../guides/capacity.md): one node did 1,000 to 1,250 proxied calls per second (these sign nothing; audit records are hash-chained and a checkpoint signs once per `checkpoint_every`, default 1,000), and token exchange did about 800 per second at 1 client and 1,700 to 1,900 at 8 with the memory store, 630 to 860 with the SQLite file. An exchange signs once; a root mint signs twice (`ou_sig` and the JWS).

## Decision Drivers

- Everything ADR-0035 required stays: the private key never on the host, every returned signature checked, keys pinned by `kid`, fail closed, no change for verifiers, file key path unchanged byte for byte.
- No heavy SDK trees. Hand-written requests on `reqwest`, `ring` and `sha2`, as Vault and the S3 sink are.
- No long-lived cloud secret on the host by default.
- Each backend testable in CI over real HTTP against a fake in the test tree, plus a live smoke script that skips without credentials.
- Every cloud API fact used here is either checked against the vendor's documentation (with its URL) or marked unverified.

## 1. The algorithm question

### Which services can sign Ed25519 today

Checked against vendor documentation on 2026-12-09 unless marked otherwise.

| Service | Ed25519 | Variant and limits | Where | Source |
| --- | --- | --- | --- | --- |
| AWS KMS | Yes. Key spec `ECC_NIST_EDWARDS25519`, key usage sign and verify | `ED25519_SHA_512` with `MessageType` `RAW` is EdDSA per FIPS 186-5 section 7.6 (pure EdDSA). `ED25519_PH_SHA_512` with `DIGEST` is HashEdDSA (pre-hashed), which attenuo's verifiers do not accept. `Message` is 1 to 4,096 bytes; larger messages must be sent as a digest | All AWS Regions, GovCloud (US) and China Regions (announced 2025-11-07) | [Sign](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html), [key specs](https://docs.aws.amazon.com/us_en/kms/latest/developerguide/symm-asymm-choose-key-spec.html), [announcement](https://aws.amazon.com/about-aws/whats-new/2025/11/aws-kms-edwards-curve-digital-signature-algorithm) |
| Google Cloud KMS | Yes. Algorithm `EC_SIGN_ED25519` | "EdDSA on the Curve25519 in PureEdDSA mode, which takes raw data as input", linked to RFC 8032 section 4. Sent as `data`, not `digest`. Size limit of `data`: not documented that we could find (unverified) | Protection level SOFTWARE only. It is not listed for HSM, HSM single-tenant or EXTERNAL | [Algorithms](https://docs.cloud.google.com/kms/docs/algorithms), [asymmetricSign](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/asymmetricSign) |
| Azure Key Vault (vaults and Managed HSM) | No. Key types are RSA, EC (P-256, P-256K, P-384, P-521) and AES; signing algorithms for EC are ES256, ES256K, ES384, ES512. Neither page names Ed25519, EdDSA or OKP | n/a | n/a | [About keys](https://learn.microsoft.com/azure/key-vault/keys/about-keys), [Managed HSM keys](https://learn.microsoft.com/en-us/azure/key-vault/managed-hsm/about-keys-details) |
| PKCS#11 3.0 | The standard defines key type `CKK_EC_EDWARDS` and mechanism `CKM_EDDSA` (section titles seen; the parameter text was not retrieved) | Thales Luna: `CKM_EDDSA` without parameters is pure Ed25519 per RFC 8032; `phFlag` selects Ed25519ph | Depends on the HSM and its firmware | [PKCS#11 3.0 mechanisms](https://docs.oasis-open.org/pkcs11/pkcs11-curr/v3.0/pkcs11-curr-v3.0.html), [Luna CKM_EDDSA](https://thalesdocs.com/gphsm/luna/7.7.0/docs/network/Content/sdk/mechanisms/CKM_EDDSA.htm) |
| AWS CloudHSM (PKCS#11, Client SDK 5) | Yes, but not through `CKM_EDDSA`: a vendor mechanism `CKM_CLOUDHSM_EDDSA` | NULL parameters give PureEdDSA, single-part only, at most 16,000 bytes. Only on `hsm2m.medium` instances in non-FIPS mode | n/a | [CloudHSM mechanisms](https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-mechanisms.html) |

Unverified: whether AWS KMS holds `ECC_NIST_EDWARDS25519` keys in its FIPS-validated HSMs on the same terms as its other keys; SoftHSM2's Ed25519 support and from which version; the `CKA_EC_PARAMS` and `CKA_EC_POINT` encodings HSM vendors use for Ed25519 (the standard allows a curve name or an OID, and the point may be wrapped in a DER OCTET STRING).

Three things follow.

1. **AWS KMS and GCP KMS can hold the key with no change for verifiers.** Both produce pure Ed25519 signatures: the same 64 bytes a file key holding the same private key makes.
2. **AWS KMS cannot sign a message over 4,096 bytes in pure Ed25519.** The JWS signing input of a deep delegation chain can be longer (ADR-0035 noted this; it has not been measured). The pre-hashed variant is not an option: it is a different signature scheme, and every verifier (the server, both SDKs, `attenuo audit verify`, third-party JOSE libraries) checks pure Ed25519.
3. **GCP holds Ed25519 keys only in software**, not in its HSMs. A buyer whose rule is "signing keys in a FIPS 140 level 3 HSM" is not served by GCP Ed25519, and would be served on GCP only by P-256.

### Options for services without Ed25519

- **E1. Add ES256 (ECDSA P-256) end to end.** Needed for Azure Key Vault, GCP HSM protection, and HSMs without EdDSA.
- **E2. Do not support those services now.** Support the ones that sign pure Ed25519; say plainly which are left out and why.

Cost of E1, read from the code:

- The token: `alg` `ES256`, a second key type in the JWKS (`EC` with `crv` `P-256` beside `OKP`), the `kid` rule over a P-256 SubjectPublicKeyInfo, `Verifier` taking two algorithms with the `alg` bound to the key (to avoid algorithm confusion), and `allowed_algs` handling.
- `ou_sig`, checkpoint and anchor signatures: today 64 raw bytes, base64url, with no algorithm field. A second algorithm needs one in the signed bytes or a rule that the `kid` decides it, a new checkpoint format version, and `audit_meta.min_reader_version` handling ([ADR-0037](0037-postgres-and-high-availability.md) section on record formats), since an older reader would misread it.
- KMS ECDSA signatures come as DER (AWS documents this for `ECDSA_SHA_256`); JOSE needs fixed-width `r || s`. A conversion, low-S normalisation questions, and fuzzing.
- ECDSA from a KMS is not known to be deterministic (unverified). The self-test's "two equal signatures" check and the secret material behind DPoP nonces and subject digests (one signature of a reserved context, same on every replica) both rely on determinism. Both need a new design for ES256, for example an HMAC key wrapped by the KMS, which is a decrypt permission and a second key.
- Both SDKs (`sdk/python/src/attenuo/token.py`, `approval.py`, `audit.py`; the TypeScript SDK) and `attenuo audit verify` learn P-256. The SDKs already sign DPoP proofs with ES256, so the curve code exists there, but token and checkpoint verification do not.
- The Lean proof is not affected: it models the covering rule and leaves signatures out ([Lean proof](../design/lean-proof.md)).
- Estimate: as large as ADR-0035 itself, touching every verifier, plus a format change that is a one-way door.

Cost of E2: Azure customers and GCP customers who require HSM protection are not served. They can still use Vault Transit (which can itself sit on an HSM) or a PKCS#11 HSM that does `CKM_EDDSA`.

**Decision: E2.** Ship AWS KMS, GCP KMS and PKCS#11 (`CKM_EDDSA`) with Ed25519. ES256 is a separate ADR, started when a customer needs Azure or GCP HSM protection, not before. Nothing in this ADR makes it harder: the signer trait gains no algorithm parameter now, and adding one later is a change of `public_key()`'s type, not of the backends' HTTP code.

### The AWS 4,096-byte limit

Options:

- **S1. Refuse to sign over 4,096 bytes with AWS KMS**, before the call, with a specific error (`signer_message_too_large`, `422` on a token route, never a token), counted. Measure the worst case and document it.
- **S2. Make tokens smaller** (shorter claims, hops by reference). A token format change for every user, to suit one backend.
- **S3. Use `ED25519_PH_SHA_512`.** Rejected above: no verifier accepts it.

**Decision: S1**, with a measurement first (plan PR 1): a test builds the largest token the config limits allow (`max_depth` 8, the largest capability sets and constraints the limits accept) and reports the signing input size, and the docs state the result. When the measured realistic maximum is under 4,096 bytes, S1 never fires in practice; when it is not, the owner decides (open question 1). Checkpoints (`[seq, head_hash, at, kid]`), anchors, `ou_sig` and the self-test message are far below the limit. Approval tokens are measured in the same test.

## 2. The backend interface

### The trait stays

`ExternalSigner` (`backend`, `public_key`, `sign`, `sign_by`) is enough for every backend here. Nothing is added to it. The work is below it: the parts of `vault_signer.rs` that are not about Vault move into a backend-neutral core, so that each backend is only its own calls.

```text
attenuo-server/src/external_signer/
  core.rs     Runner, FailFast and ProbeGuard, the wait bound, retry and backoff,
              metrics, the generic pin rules, the cleartext and redirect rules,
              the answer cap, error mapping helpers
  vault.rs    Transit: read key, sign            (today's vault_signer.rs, moved)
  aws_kms.rs  GetPublicKey, Sign                  (on cloud::aws)
  gcp_kms.rs  getPublicKey, asymmetricSign        (on cloud::gcp)
  pkcs11.rs   C_FindObjects, C_Sign               (behind the `pkcs11` feature)
```

Inside the core, a backend implements one private trait:

```rust
trait Backend: Send + Sync + 'static {
    const NAME: &'static str;                 // "vault", "aws_kms", "gcp_kms", "pkcs11"
    type Version: Clone + Eq + Display;       // Vault: u64; AWS: key ARN; GCP: version number; PKCS#11: CKA_ID
    fn read_versions(&self, wanted: &[Self::Version], by: Instant)
        -> Result<Vec<(Self::Version, [u8; 32])>, SignerError>;
    fn sign_once(&self, version: &Self::Version, message: &[u8], by: Instant)
        -> Result<Vec<u8>, SignerError>;
    fn max_message(&self) -> Option<usize>;   // AWS: Some(4096)
}
```

The core wraps it in a `CoreSigner<B>` that implements `ExternalSigner` exactly as `VaultSigner` does today: fail-fast gate, deadline, one call, the signature checked against the pinned version's public key, the result settled and counted. The pin rules (`pinned_versions`) become generic over `B::Version`, with the same messages. Vault moves onto it first with no behaviour change (plan PR 2), so the security-critical rules are moved once and tested with the backend that already has a full suite.

### Health and `/readyz`

No backend gets a health probe of its own. A probe would be a `Sign` (costs quota and fills the KMS log) or a read that does not show that signing works. `/readyz` keeps `checks.signer` (`ok` or `failing`, from the last signature) without changing `ready`, as ADR-0035 decided: every replica shares the one key service, so taking all out of rotation only adds a second outage. It gains `checks.signer_credentials` (`ok`, `expiring`, `failing`) for AWS and GCP: the state of the background credential refresh (section 3), which is the one failure attenuo can see coming.

### Per-backend mapping

**AWS KMS** (`[issuer.aws_kms]`):

- A "version" is a KMS key. Asymmetric KMS keys support neither automatic nor on-demand rotation; rotation is a new key ([rotate keys](https://docs.aws.amazon.com/kms/latest/developerguide//rotate-keys.html)). So the config names the signing key by **full key ARN** (`key_arn`), and older keys to keep verifying by ARN (`verify_key_arns`). Aliases are refused: anyone with `kms:UpdateAlias` could point one at another key, and while the pins would catch it, an ARN makes the signing key an explicit, reviewed value.
- Public key: `GetPublicKey` returns `PublicKey` as a DER `SubjectPublicKeyInfo` (base64 over HTTP), with `KeySpec`, `KeyUsage` and `SigningAlgorithms` ([GetPublicKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html)). attenuo requires `KeySpec` `ECC_NIST_EDWARDS25519`, `KeyUsage` `SIGN_VERIFY`, `ED25519_SHA_512` among `SigningAlgorithms`, and the DER to be exactly the 44-byte Ed25519 SPKI (the fixed 12-byte prefix `302a300506032b6570032100` and 32 bytes). Anything else is refused, never parsed loosely.
- Sign: `Sign` with `KeyId` = the ARN, `Message` = the bytes (base64), `MessageType` `RAW`, `SigningAlgorithm` `ED25519_SHA_512`. The answer's `KeyId` must equal the ARN and its `SigningAlgorithm` must be `ED25519_SHA_512`; `Signature` must decode to 64 bytes ([Sign](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html)). A message over 4,096 bytes is refused before the call (`max_message`).
- Errors ([Sign errors](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html)): `DependencyTimeoutException`, `KeyUnavailableException`, `KMSInternalException` (all 500, documented as retryable) map to `unavailable` and are retried; `DisabledException`, `KMSInvalidStateException`, `NotFoundException`, `InvalidKeyUsageException`, `InvalidGrantTokenException` (400) and access denial map to `denied` or `bad_response` and are not retried. Throttling is retried within the bound (below). Unverified: the exact error type name of a throttled request (the quota page does not name it for KMS in general), and the JSON protocol headers (`X-Amz-Target: TrentService.Sign`, `Content-Type: application/x-amz-json-1.1`), which the vendor pages we fetched do not show. The live smoke script checks both.

**Google Cloud KMS** (`[issuer.gcp_kms]`):

- A version is a `cryptoKeyVersion` number, named in the resource path, so pinning is natural: `key` = `projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>`, `key_version` = a number (required; no `"latest"`, see rotation), `verify_versions` = older numbers. attenuo does not list versions, so it needs only `cloudkms.cryptoKeyVersions.viewPublicKey` and `cloudkms.cryptoKeyVersions.useToSign`, not `list`.
- Public key: `GET .../cryptoKeyVersions/<n>/publicKey` returns `pem`, `algorithm`, `pemCrc32c`, `name`, `protectionLevel` ([getPublicKey](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/getPublicKey)). attenuo requires `algorithm` `EC_SIGN_ED25519`, `name` equal to the version asked for, `pemCrc32c` correct, and the PEM to hold exactly the 44-byte Ed25519 SPKI. `protectionLevel` is logged at start and on reload; an optional `protection_level` key refuses a mismatch.
- Sign: `POST .../cryptoKeyVersions/<n>:asymmetricSign` with `data` (base64) and `dataCrc32c`. The answer must have `verifiedDataCrc32c` true, `name` equal to the version, and `signatureCrc32c` matching `signature` ([asymmetricSign](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/asymmetricSign)). The documentation says to discard and retry on a CRC mismatch; attenuo retries once within the bound, then fails. CRC32C (Castagnoli) is about 20 lines by hand with the RFC 3720 test vectors; no crate is added. The Ed25519 check after it is the real integrity check; the CRC catches corruption before a retry is wasted on a signature check.
- Errors: `429` and `RESOURCE_EXHAUSTED` are throttling, `5xx` unavailable, `401`/`403` denied, `404` and `400` bad response. The exact error JSON shape is unverified and read leniently for the message only.

**PKCS#11** (`[issuer.pkcs11]`, cargo feature `pkcs11`, off by default):

- The vendor library is loaded into the process. That is code execution by whoever controls the file, so `module_path` must be an absolute path to a regular file not writable by others, and `module_sha256` pins its digest (required).
- The key is found by `CKA_LABEL` or `CKA_ID`, and must be `CKK_EC_EDWARDS` with `CKA_SIGN` true, `CKA_SENSITIVE` true and `CKA_EXTRACTABLE` false (a key that can be exported is refused: the point is that it cannot leave). The public key comes from the matching public object's `CKA_EC_POINT`, accepted as 32 raw bytes or a DER OCTET STRING of 32 bytes, and `CKA_EC_PARAMS` as the edwards25519 OID or curve name (encodings unverified, see above). A "version" is a key object; rotation is a new object, as on AWS.
- Sign: `C_SignInit` with `CKM_EDDSA` and no parameters (pure Ed25519), `C_Sign`. CloudHSM's vendor mechanism is a later option, not in the first PR.
- The PIN comes from `pin_path` (a file, mode 0600, same rules as the Vault token file). Never from the config file.
- A C call cannot be interrupted. Calls run on a small pool of threads with one session each; the caller waits at most the bound, as the `Runner` does today, and a thread stuck in the library is abandoned and counted. When every session is stuck the signer fails at once rather than queue.
- It brings the `cryptoki` crate (and through it `libloading` and `unsafe` FFI) into the build only with the feature on. The licence and advisories are checked against `deny.toml` in that PR (unverified now).

### Key versions, rotation and pinning

Unchanged from ADR-0035 in substance. `expected_kids` is required for every backend, the signing key's `kid` must be listed, a key or version that is not pinned is left out of the JWKS, and the weak-key check runs on every public key. A rotation is: create the new key or version in the KMS; add it to the verify list and its `kid` to `expected_kids`; reload every node (published, not signing); wait for JWKS caches; switch the signing key; reload again. Retiring a key keeps its public key in `previous_key_paths` until the tokens and checkpoints it signed no longer need it; the start and reload refusals for audit `kid`s apply as they do for Vault. GCP has no `"latest"`: with replicas it lets a restarted node sign with a key the others do not publish yet, and a number costs one line.

### Verifying every signature

As today, twice: the core checks the signature against the pinned public key of the version it asked, and `IssuerKey::sign_raw_by` checks it again. A backend that answers with another key's signature, a flipped bit or a wrong length yields `bad_signature`, is never retried, and opens the fail-fast window.

### Latency, quotas, and why every token is still signed in the KMS

Quotas, verified:

- AWS KMS: `Sign` and `Verify` share one quota per key type, per account and Region, per second: 1,000 for ECC keys, adjustable ([request quotas](https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html)). The page names Ed25519 only for `GenerateDataKeyPair`; that Ed25519 `Sign` counts under the ECC quota is our reading, unverified.
- GCP KMS: until 2026-02-16, 60,000 cryptographic requests per minute per calling project (1,000 per second on average); from then, software usage of 6,000,000 tokens per minute per project and Region with an `asymmetricSign` on a software key costing 100 tokens, which is again 60,000 signatures per minute. Both adjustable ([quotas](https://docs.cloud.google.com/kms/quotas)).

Against the measured rates: one node exchanging 630 to 1,900 tokens a second, or minting roots at two signatures each, can reach a 1,000-per-second quota alone, and every other user of the account or project shares it. Latency of one KMS call has not been measured (unverified; a regional HTTPS call is expected to cost milliseconds, not microseconds).

Options:

- **A. Every signature in the KMS** (ADR-0035 option A).
- **B. A short-lived delegation key in memory, certified by the KMS key**, signing tokens locally.

B removes the quota and the latency, but brings back what ADR-0035 rejected: a usable signing key in process memory that signs offline, with no KMS log entry, until its certificate expires; and a certificate format every verifier must learn (both SDKs, `audit verify`, third-party JOSE libraries that today need only the JWKS). Revoking the cloud role would no longer stop signing at once. The trust story changes from "every signature is in the KMS log" to "every delegation key is".

**Decision: A.** It is the only option that keeps what buyers asked for. The ceiling is stated in the docs: about 1,000 signatures per second per account and Region (AWS) or per project (GCP), shared, adjustable by a quota request. Two changes keep attenuo's own use low: an approval's token is cached so polling does not sign again (ADR-0035 follow-up 8), and a throttled answer is handled as below. B stays a possible later ADR with its trade-off written down.

### Retries, timeouts and failing closed

- The bound is the same: `timeout_ms` per attempt (default 1,000), `max_attempts` (default 2), all of one signature within 2,500 ms, checked when the config is read. The audit `SIGNING_BUDGET` and the checkpoint slack of ADR-0035 apply unchanged.
- Retried: connection errors, timeouts, `5xx`, the documented retryable KMS errors, a CRC mismatch (GCP), and throttling. Never retried: `4xx` other than throttling, a refused credential (after one credential refresh, below), a bad signature.
- **Throttling gets its own kind**, `throttled`, in `SignerErrorKind`, so `signer_requests_total{result="throttled"}` tells a quota problem from an outage. A throttled answer does **not** open the fail-fast window: at a quota, failing every signature for 2 s would turn a brief excess into a 2 s outage. It is retried with jitter within the bound and then fails that one request with `503 signer_unavailable` and `Retry-After: 1`.
- A request whose credential is refused (`403` after an expiry) triggers one synchronous credential refresh within the bound, then one more attempt.
- Everything else fails closed exactly as with Vault: no token without a signature that verifies, audit appends stop at the bound, the start is refused when the KMS cannot sign, and a keys reload that cannot connect changes nothing (`422 keys_signer_failed`).

## 3. Authentication without long-lived secrets

Credentials are a source named in the config, never a chain of guesses: an SDK-style default chain can pick up a developer's static key from the environment where a role was meant.

### AWS

`credentials = "web_identity" | "container" | "static"`, required.

- **`web_identity`** (IAM Roles for Service Accounts and any OIDC workload identity): read the projected token from `web_identity_token_path` (default from `AWS_WEB_IDENTITY_TOKEN_FILE`) and `role_arn` (default from `AWS_ROLE_ARN`), and call STS `AssumeRoleWithWebIdentity`, which "does not require the use of AWS security credentials"; the answer holds `AccessKeyId`, `SecretAccessKey`, `SessionToken` and `Expiration`, by default for 3,600 s, at least 900 ([AssumeRoleWithWebIdentity](https://docs.aws.amazon.com//STS/latest/APIReference/API_AssumeRoleWithWebIdentity)). The documented answer is XML. No XML crate is in the tree; a strict extractor of these four elements (exactly one of each, no entities, bounded size) is about 60 lines with a fuzz target. Unverified: whether STS answers JSON when asked, which would remove the extractor; the regional STS endpoint names.
- **`container`** (EKS Pod Identity, ECS): `GET` the URL in `AWS_CONTAINER_CREDENTIALS_FULL_URI` with the `Authorization` header read from `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` ([container provider](https://docs.aws.amazon.com/sdkref/latest/guide/feature-container-credentials.html)). EKS sets `http://169.254.170.23/v1/credentials` and a token file under `/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/` ([Pod Identity](https://docs.aws.amazon.com/eks/latest/userguide/pod-id-how-it-works.html)). Plain `http://` is allowed only to a loopback address or the two link-local addresses AWS uses (`169.254.170.2`, `169.254.170.23`), no redirects, no proxy. Unverified: the JSON field names of the answer (expected as STS's), and the IPv6 address of the EKS agent.
- **`static`**: access key and secret from files (`access_key_id_path`, `secret_access_key_path`), never the config file or `AWS_*` variables. Allowed for on-premises hosts that reach KMS without a role, with a start-up warning that the key is long-lived. Open question 5.
- EC2 instance roles (IMDSv2) come in a later PR; the IMDSv2 flow is unverified here.
- **Refresh.** Temporary credentials are refreshed in the background at two thirds of their lifetime, never on the signing path, so a signature never waits for STS. A refresh that fails is retried with backoff; `/readyz` shows `signer_credentials: expiring` within 5 minutes of expiry and `failing` after. A `403` on `Sign` triggers one refresh within the signature's bound.
- **Sharing SigV4.** Yes. `sigv4_authorization`, `SigV4Request`, `uri_encode` and the credential type move from `sink.rs` to `cloud/aws/sigv4.rs` with their AWS test vectors, and both the S3 sink and KMS use them. The S3 sink then gains the same credential sources (a follow-up, not needed by this ADR, but it removes the sink's "nothing refreshes them").
- Unverified: the allowed clock skew for SigV4. attenuo logs the server's `Date` on a signature-mismatch error so skew is visible.

### Google Cloud

`credentials = "metadata" | "external_account"`, required.

- **`metadata`** (GKE Workload Identity Federation, Compute Engine, Cloud Run): `GET http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token` with `Metadata-Flavor: Google` (the GKE metadata server answers at `169.254.169.254:80`); the token lives one hour by default ([Workload Identity Federation for GKE](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/workload-identity)). IAM roles can be granted to the Kubernetes principal directly, with no service account. The `Metadata-Flavor` header name and answer fields (`access_token`, `expires_in`) are from memory, unverified; the smoke script checks them. Plain HTTP only to that name or address, no proxy.
- **`external_account`** (workload identity federation from outside GCP, such as from AWS or an on-premises OIDC issuer): a later PR. It reads a credential configuration file and exchanges a token at Google's STS; the details are unverified.
- Service account key files are refused: they are long-lived secrets, which is what this ADR avoids.
- Refresh: as AWS, in the background, with the same `/readyz` states.

### PKCS#11

A PIN in a file. HSM vendors' own client authentication (certificates, partitions) is configured in the vendor library, outside attenuo.

### Dependencies

None new for AWS and GCP: `reqwest`, `ring`, `sha2`, `hmac`, `serde_json`, `base64`, `time`. Hand-written: CRC32C, the STS XML extractor, the SPKI check. PKCS#11 adds `cryptoki` behind a feature.

## 4. Configuration

One table per backend, the same shape as `[issuer.vault]`:

```toml
[issuer.aws_kms]
region          = "eu-west-1"
key_arn         = "arn:aws:kms:eu-west-1:<account>:key/<key id>"
verify_key_arns = []                     # older keys still in the JWKS
expected_kids   = ["<kid>"]              # required, not empty
credentials     = "web_identity"         # or "container", "static"
# endpoint      = "https://kms.eu-west-1.amazonaws.com"   # a VPC or FIPS endpoint, or a fake
# ca_pem_path   = "/etc/attenuo/kms-ca.pem"               # then only these roots
timeout_ms      = 1000
max_attempts    = 2

[issuer.gcp_kms]
key             = "projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>"
key_version     = 1
verify_versions = []
expected_kids   = ["<kid>"]
credentials     = "metadata"
# protection_level = "SOFTWARE"

[issuer.pkcs11]                          # only in a build with the `pkcs11` feature
module_path     = "/usr/lib/vendor/libhsm.so"
module_sha256   = "<hex digest of the library>"
slot_label      = "attenuo"
key_label       = "attenuo-issuer"
pin_path        = "/etc/attenuo/hsm-pin"
expected_kids   = ["<kid>"]
```

Exactly one key source: `private_key_pem_path`, `[issuer.vault]`, `[issuer.aws_kms]`, `[issuer.gcp_kms]` or `[issuer.pkcs11]`; two refuse to start, naming both. `[issuer.pkcs11]` in a build without the feature refuses to start and says so. None of these keys can be set from environment overrides beyond what `[issuer.vault]` allows today (the same rule, checked by the existing guard).

Rejected: one `[issuer.external]` table with `backend = "..."`. The keys differ per backend (ARNs, resource paths, versions, module paths), so a single table would either accept keys that mean nothing for the chosen backend or need per-backend validation anyway; typed tables get exact errors from the parser, are covered by the reference-config guard, and keep `[issuer.vault]` as it is.

**The audit chain key** is the issuer key, so it moves with it. No separate configuration.

**Tenants** ([ADR-0039](0039-multi-tenancy-and-console-sso.md)). Exactly one of `keys_directory`, `[tenancy.vault]`, `[tenancy.aws_kms]`, `[tenancy.gcp_kms]`, `[tenancy.pkcs11]`, and it must match the platform's backend (it reuses its connection and credentials):

- `[tenancy.aws_kms.tenants.<tenant>]` `key_arn`, `verify_key_arns`, `expected_kids`. There is no prefix rule: AWS key ARNs are generated, so each tenant's is written down.
- `[tenancy.gcp_kms]` `key_ring` and `key_prefix`, tenant key `<key_ring>/cryptoKeys/<key_prefix><tenant>`, with `[tenancy.gcp_kms.tenants.<tenant>]` `key_version`, `verify_versions`, `expected_kids`. The start is refused when a tenant's key path would be the platform's own, as `[tenancy.vault]` does.
- `[tenancy.pkcs11.tenants.<tenant>]` `key_label`, `expected_kids`.
- The existing rules hold: a tenant with no pin has no keys and fails closed; `tenant_key_shared` refuses a `kid` already used by the platform or another tenant; tenant key loads have the 5 s and 20 s bounds.
- One quota is shared by all tenants of an account or project, so one busy tenant can throttle the others. Each tenant's signatures go through its in-flight share already ([config](../reference/config.md)); the plan adds a per-tenant cap on concurrent signer calls.

**HA** ([ADR-0037](0037-postgres-and-high-availability.md)). Two or more nodes use the same KMS key: the leader signs, standbys connect and run the self-test at start so a failover finds a working signer. Ed25519 is deterministic, so every node derives the same DPoP nonce key and subject digest key from the same key, and nonces survive a failover. Every node's role needs `kms:Sign` (AWS) or `useToSign` (GCP); they share the quota.

## 5. Testing

- **Fakes in the test tree**, as `tests/fake_vault`: `tests/fake_aws_kms` (KMS JSON API, an STS `AssumeRoleWithWebIdentity` endpoint, a container credentials endpoint), `tests/fake_gcp_kms` (the two KMS methods with CRC32C, a metadata token endpoint). Real HTTP and HTTPS with a private CA made at run time, keys made at run time with `ring`. The AWS fake recomputes the SigV4 signature of each request with the secret it issued and refuses a mismatch, so a change to what attenuo signs is caught; that it matches AWS is shown by the existing AWS test vectors, not by the fake. Each fake can answer with another key's signature, a flipped bit, a short signature, the wrong `KeyId` or `name`, a wrong CRC, throttling, `5xx`, slow answers, expired credentials and redirects.
- **The suite per backend** mirrors `tests/vault_signer.rs`: signing of tokens and checkpoints with JWKS and `audit verify`; outage, recovery and the fail-fast window; throttling that does not open the window; wrong signatures refused and counted; rotation with pins and reloads; every start refusal; credential refresh before expiry, and a `403` after expiry recovered by one refresh; the AWS 4,096-byte refusal; tenant keys with cross-tenant negative cases.
- **PKCS#11 in CI** with a software token under the feature: SoftHSM2 if its Ed25519 support holds (unverified), otherwise `kryoptic`, a PKCS#11 soft token written in Rust whose source has an EdDSA module ([kryoptic-lib](https://docs.rs/crate/kryoptic-lib/1.4.0/source/src/ossl/eddsa.rs)); unverified that it builds without OpenSSL, which `deny.toml` bans in the main tree (a CI-only tool outside the workspace is not covered by that ban).
- **Live smoke scripts**, not in CI, skipping with exit 0 without credentials: `scripts/live-aws-kms-smoke.sh` (needs an AWS profile with rights to create and schedule deletion of a key), `scripts/live-gcp-kms-smoke.sh` (needs `gcloud` and a project), `scripts/live-pkcs11-smoke.sh` (SoftHSM2 or a vendor module path). Each creates an Ed25519 key, checks the API shapes the code reads (the unverified facts above), runs a start with `expected_kids = []` to read the `kid`, mints, exchanges, verifies with `openssl`, signs a checkpoint, rotates, and removes what it made.
- **Emulators.** LocalStack has a KMS emulation; whether it supports `ECC_NIST_EDWARDS25519` is unverified (we found no statement), and an emulator does not prove AWS's behaviour either. Google ships no KMS emulator that we know of (unverified). Neither is used in CI; the fakes are, and the live scripts are the check against the real services.
- **What stays unverified until someone runs the live scripts:** every fact marked unverified above, the latency of one signature, the real error bodies, the STS answer shape, the metadata token answer, and the quota class of Ed25519 on AWS. The docs say so, as the Vault section of the deploying guide does today.

## 6. Threats

Covered, as for Vault: the private key never on the host, disk, backup, image or core dump; revoking the role or key policy ends signing at once; every signature checked against a pinned key before use; a KMS (or a path to it) that answers with another key cannot make attenuo publish or use that key until an operator pins its `kid`; weak keys refused.

Not covered, said plainly:

- **A compromised host can ask the KMS to sign anything while it runs.** Tokens for any user, approval tokens, checkpoints over a rewritten log. The protection is that this stops when the role is revoked and that each signature is logged by the KMS, not that it cannot happen.
- **The cloud credentials are on the host.** Temporary credentials read from memory or from the credential endpoint work from anywhere until they expire (an hour by default for STS and for GKE tokens) unless the key policy limits where they may be used. The guide recommends key policy conditions that restrict `kms:Sign` to the role and, where available, to a VPC endpoint (the condition keys are unverified here). Anything else in the pod or on the node that can reach the credential endpoint can use the same role.
- **Who controls the cloud account controls the key.** Anyone who can change the key policy, create keys or repoint grants can sign or deny signing. Pins stop a substituted key from being trusted, not from being asked.
- **Deleting or disabling the key** stops all signing (an outage) and, without the public key kept in `previous_key_paths`, breaks verification of what it signed. The guide says to keep the public keys and to put a deletion window on the key (AWS's waiting period is unverified here).
- **GCP Ed25519 keys are software-protected**, not in an HSM. Said in the config reference and guide.
- **PKCS#11 loads vendor code into the process.** The digest pin limits it to the library the operator chose; it does not make that library trustworthy.

What KMS audit logs add: one entry per signature, with the caller identity and time, which can be reconciled with attenuo's own log after an incident to find tokens minted outside it. AWS records KMS API calls in CloudTrail and GCP in Cloud Audit Logs; whether `Sign` and `asymmetricSign` are logged by default, or need data access logging turned on (GCP), is unverified, and the guide will say which settings to check. The secret material signature (ADR-0035) is a response value: on AWS and GCP the audit logs are not expected to record response bodies (unverified), unlike Vault's HMAC-by-default which needed a warning.

## 7. A seam for BYOK

ADR-0040, written in parallel, uses customer keys to encrypt data and needs wrap and unwrap on the same key services. It is not designed here. The shared layer this ADR builds is:

```text
attenuo-server/src/cloud/
  http.rs        the client rules: https only (loopback and listed link-local exceptions),
                 no redirects, no proxy for link-local, answer cap, CA file as the only roots
  runner.rs      the blocking bridge (today's Runner)
  retry.rs       attempts, jittered backoff, the deadline
  aws/sigv4.rs   request signing (moved from sink.rs)
  aws/creds.rs   web_identity, container, static; background refresh
  aws/kms.rs     KmsClient::call(target, json) -> json, error mapping
  gcp/token.rs   metadata, later external_account; background refresh
  gcp/kms.rs     KmsClient::call(method, path, json) -> json, CRC32C
  pkcs11.rs      module loading with the digest pin, the session pool
```

The signer uses `KmsClient::call` for `GetPublicKey`, `Sign`, `getPublicKey` and `asymmetricSign`. BYOK adds its own operations (encrypt and decrypt, or wrap and unwrap) on the same clients, with their own error mapping, and may use a separate role or credential source for them, which the plan allows by building one client per configured section. Neither design depends on the other beyond this layer.

## Consequences

- Good, because AWS KMS and GCP KMS hold the issuer key with no change to tokens, the JWKS, the SDKs or `audit verify`.
- Good, because no SDK enters the tree, and SigV4 is shared with the S3 sink, which can then refresh its credentials.
- Good, because the pin, fail-fast and wait rules are moved once into a core and every backend inherits them.
- Bad, because Azure and GCP HSM-protected keys are not supported until ES256 exists.
- Bad, because AWS cannot sign a token whose signing input exceeds 4,096 bytes.
- Bad, because each KMS is a quota and an availability dependency of minting, at about 1,000 signatures per second per account or project unless raised.
- Neutral, because `SignerErrorKind` gains `throttled`, which breaks code that matches it exhaustively (unreleased).

### Confirmation

Each plan PR lists its tests and mutation checks ([plan](../design/kms-signer-plan.md)). Before this ADR is accepted, the three live scripts must have run once against real services and their results be written into this ADR, replacing the unverified marks they settle.

## Open questions for the owner

1. **The AWS 4,096-byte limit.** Refuse over-long tokens with `signer_message_too_large` (S1), or hold AWS back until the measurement is in? Recommendation: build S1, and publish the measured worst case with the AWS backend; if realistic chains exceed it, take token size up as its own change.
2. **GCP software-protected keys.** Ship GCP with Ed25519 keys that are software-protected only? Recommendation: yes, with the protection level shown at start and in the docs, since the key still never reaches the host.
3. **ES256.** Start the second algorithm now for Azure and HSM-protected GCP keys? Recommendation: no; start it when a customer needs one of those, as its own ADR.
4. **PKCS#11 packaging.** A cargo feature off by default, with a separate release artifact? Recommendation: yes, and CloudHSM's vendor mechanism only on request.
5. **Static AWS keys.** Allow `credentials = "static"` (from files, with a warning) for on-premises hosts? Recommendation: allow it, since the alternative is no AWS KMS for those hosts, and steer them to IAM Roles Anywhere in the guide (its fit is unverified).
