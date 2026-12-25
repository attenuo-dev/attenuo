---
status: proposed
date: 2026-12-09
decision-makers: []
consulted: []
informed: []
---

# ADR-0041. Cloud KMS and HSM signers: the KMS signs the audit chain directly and certifies short-lived token keys; AWS KMS and Google Cloud KMS with Ed25519, PKCS#11 behind a build feature, no second signature algorithm yet

## Context and Problem Statement

[ADR-0035](0035-external-signer.md) made the issuer key pluggable and shipped one backend, HashiCorp Vault Transit (`[issuer.vault]`), which is asked for every signature. Enterprises that run on AWS or Google Cloud, or that hold keys in a hardware security module, ask for their own key service: AWS KMS, Google Cloud KMS, and HSMs through PKCS#11. Some also ask for Azure Key Vault.

Which of these can hold attenuo's key, what should the key service sign (every token, or the audit chain and something less frequent), how attenuo authenticates without a long-lived secret, and what changes for tenants, HA, testing, cost and the threat model?

This revision follows an architecture review of the first draft. The review found that the AWS message limit bites ordinary tokens, not only deep chains, that checkpoints share the quota and the fail-fast window with tokens, and several errors about the code. Each point was checked against the code; where this ADR now differs from the first draft, it says why.

### What existed when this was written (read from the code on 2026-12-09)

The [plan](../design/kms-signer-plan.md) says what has changed since: `vault_signer.rs` is now `external_signer/`, with the shared core apart from the Vault calls (PR 2a) and a window per signature class (PR 2b).

- **One key signs everything.** The issuer key signs access tokens (JWS, `alg` `EdDSA`: `Header::new(Algorithm::EdDSA)` in `crates/attenuo-token/src/issuer.rs`), the originating-user signature `ou_sig`, approval tokens, audit checkpoints and prune anchors. The audit chain is signed through `issuer.detached_signer()`, handed to `open_storage` in `crates/attenuo-server/src/state.rs` (around line 484): that is the seam where a separate audit key would go.
- **A token carries every hop's full capability set.** `Hop` in `crates/attenuo-core/src/chain.rs` holds `agent`, `capabilities`, `issued_at`, `expires_at` and `lease`; `Claims` in `crates/attenuo-token/src/claims.rs` adds `iss`, `aud`, `resources`, `sub`, a nested `act` per hop, `jti`, `iat`, `exp`, `typ`, `ou_sig`, `ou_sig_v`, `ou_kid` and `cnf`. A hop may hold up to `MAX_CAPABILITIES` = 1,024 capabilities (`crates/attenuo-core/src/capability.rs`). `[issuer] max_depth` defaults to 8 and has no upper bound in `config.rs`. The verified-token cache already allows 16 KiB entries ([performance](../design/performance.md)).
- **The signer trait.** `ExternalSigner` in `crates/attenuo-token/src/signer.rs`: `backend()`, `public_key() -> [u8; 32]`, `sign(message)`, `sign_by(message, deadline)`. `IssuerKey::sign_raw_by` checks every returned signature against the public key with `ring` before use. `SignerErrorKind` has five kinds.
- **Determinism is relied on.** `Issuer::self_test` signs one message twice and requires equal signatures; `Issuer::secret_material` keys the DPoP nonces and subject digests with one signature of a reserved context (`issuer.rs`, around lines 195 to 231). Pure Ed25519 as RFC 8032 specifies it is deterministic, but a verifier cannot tell a deterministic signature from one made with a random nonce, so an HSM that hedges its nonce produces valid signatures that fail the self-test.
- **The Vault backend.** `crates/attenuo-server/src/vault_signer.rs` holds, mixed with the Vault calls, the `Runner` (a thread with its own runtime), the fail-fast window (2 s, one probe), the bound on one signature (2,500 ms, equal to `attenuo_audit::SIGNING_BUDGET`), the pin rules (`pinned_versions`, which read Vault's whole key listing, resolve `"latest"`, and name every listed version in their messages), the weak-key refusal, cleartext only to a loopback address written as one (names such as `localhost` refused, around lines 94 to 100), no redirects, a 256 KiB answer cap, and the metrics. Vault's `429` maps to `Unavailable` and opens the fail-fast window (around line 981).
- **Tenants do not share a connection.** `tenancy/keys.rs` (`vault_section`, around lines 225 to 266) clones `[issuer.vault]` per tenant, and `vault_signer::connect` builds a new HTTP client, runner thread and fail-fast window for each.
- **Checkpoints gate every decision.** An ordinary audit append is refused once the log holds `checkpoint_every + min(64, checkpoint_every)` entries past its newest checkpoint, 1,063 at the default (`ordinary_tail_limit` in `crates/attenuo-audit/src/chain_engine.rs`). Every tool call writes a record, so a signer that cannot sign checkpoints stops every tool call within about a thousand calls.
- **The audit key check skips file keys.** `check_external_audit_kids` (`state.rs`, around line 1401) returns early when the signing key is a file, so a move back from an external key to a file key that forgets the old public key starts cleanly and leaves `audit verify` failing.
- **AWS request signing exists.** The S3 checkpoint sink signs with hand-written SigV4 (`sigv4_authorization` in `crates/attenuo-server/src/sink.rs`), tested against AWS's examples. Its static credentials are read in `S3Deliver::from_config` and never refreshed. No AWS or Google SDK is in `Cargo.lock`; `deny.toml` bans `openssl`, `openssl-sys` and `native-tls`; there is no XML parser, CRC32C crate or PKCS#11 crate.
- **Throughput.** [Capacity](../guides/capacity.md): token exchange did 630 to 860 per second on the SQLite file store (1,700 to 1,900 at 8 clients only with the tests-only memory store); proxied calls did 1,000 to 1,250 per second on the file store. An exchange signs once, a root mint twice.

## Decision Drivers

- The private key that the organisation controls never exists on the host.
- Every signature the key service returns is checked against a key pinned by `kid`. Fail closed.
- No change for token verifiers (both SDKs, third-party JOSE libraries, the proxy) and none for `attenuo audit verify` beyond which key set it is given.
- Token load, throttling or an outage of token signing must not stop the audit chain, since that stops every tool call.
- No heavy SDK trees; no long-lived cloud secret on the host by default.
- Every cloud API fact used is checked against vendor documentation (with its URL) or marked unverified, and the unverified facts that could overturn a decision are listed with that decision.

## 1. The algorithm question

### Which services can sign Ed25519 today

Checked against vendor documentation on 2026-12-09 unless marked otherwise.

| Service | Ed25519 | Variant and limits | Where | Source |
| --- | --- | --- | --- | --- |
| AWS KMS | Yes. Key spec `ECC_NIST_EDWARDS25519` | `ED25519_SHA_512` with `MessageType` `RAW`: EdDSA per FIPS 186-5 section 7.6 (pure). `ED25519_PH_SHA_512` with `DIGEST`: HashEdDSA, which attenuo's verifiers do not accept. `Message` 1 to 4,096 bytes. Read again on 2026-12-22: neither has changed (section 2) | All Regions, GovCloud (US) and China (announced 2025-11-07) | [Sign](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html), [key specs](https://docs.aws.amazon.com/us_en/kms/latest/developerguide/symm-asymm-choose-key-spec.html), [announcement](https://aws.amazon.com/about-aws/whats-new/2025/11/aws-kms-edwards-curve-digital-signature-algorithm) |
| Google Cloud KMS | Yes. `EC_SIGN_ED25519` | "PureEdDSA mode, which takes raw data as input" (RFC 8032 section 4). Size limit of `data`: not documented that we found | SOFTWARE protection only; not HSM, HSM single-tenant or EXTERNAL | [Algorithms](https://docs.cloud.google.com/kms/docs/algorithms), [asymmetricSign](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/asymmetricSign) |
| Azure Key Vault and Managed HSM | No. RSA, EC P-256, P-256K, P-384, P-521, AES; EC signing ES256, ES256K, ES384, ES512. Neither page names Ed25519, EdDSA or OKP | n/a | n/a | [About keys](https://learn.microsoft.com/azure/key-vault/keys/about-keys), [Managed HSM keys](https://learn.microsoft.com/en-us/azure/key-vault/managed-hsm/about-keys-details) |
| PKCS#11 3.0 | The standard defines `CKK_EC_EDWARDS` and `CKM_EDDSA` (section titles seen; parameter text not retrieved) | Thales Luna: `CKM_EDDSA` without parameters is pure Ed25519 per RFC 8032 | Depends on the HSM | [PKCS#11 3.0](https://docs.oasis-open.org/pkcs11/pkcs11-curr/v3.0/pkcs11-curr-v3.0.html), [Luna](https://thalesdocs.com/gphsm/luna/7.7.0/docs/network/Content/sdk/mechanisms/CKM_EDDSA.htm) |
| AWS CloudHSM (Client SDK 5) | Through a vendor mechanism `CKM_CLOUDHSM_EDDSA`, not `CKM_EDDSA` | PureEdDSA with NULL parameters, single-part, at most 16,000 bytes; only `hsm2m.medium` in non-FIPS mode (the page as of 2026-12-06) | n/a | [CloudHSM mechanisms](https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-mechanisms.html) |

### Options for services without Ed25519

- **E1. Add ES256 end to end** (Azure, GCP HSM protection, HSMs without EdDSA).
- **E2. Support only services that sign pure Ed25519 now.**

E1 costs: a second `alg` and JWK type with the algorithm bound to the key; an algorithm field or `kid` rule for `ou_sig`, checkpoints and anchors, which is a checkpoint format change behind `min_reader_version` ([ADR-0037](0037-postgres-and-high-availability.md)); DER-to-JOSE conversion of KMS ECDSA signatures (AWS documents DER for `ECDSA_SHA_256`); a new design for the self-test and the secret material, since KMS ECDSA is not known to be deterministic (unverified); P-256 token and checkpoint verification in both SDKs and `audit verify`. The Lean proof is not affected: it models the covering rule, not signatures ([Lean proof](../design/lean-proof.md)). E2 costs Azure and HSM-protected GCP keys.

**Decision: E2 for the steps up to plan PR 12, then ES256.** ES256 is a numbered step of the [plan](../design/kms-signer-plan.md) (PR 13), opt-in, with an ADR of its own, [ADR-0047](0047-tokens-signed-with-es256.md). It serves two needs: tokens signed directly by an AWS KMS key (section 2), and keys in Azure or under Google's HSM protection, which cannot sign Ed25519 at all. It comes last because a second algorithm touches the server, the proxy, both SDKs and `ou_sig`, and because the steps before it can be used without it. For the second need the delegated design makes it smaller: only the certification and the audit signatures would come from the KMS as ES256, and tokens could stay Ed25519.

## 2. What the key service signs

### How large is a token's signing input

The JWS signing input is `base64url(header) "." base64url(claims)`. The sizes below were measured on 2026-12-22 on tokens made by the issuer in `crates/attenuo-token` (plan PR 1; `tests/signing_input_sizes.rs`, which fails when they change). The inputs are fixed: issuer `https://attenuo.internal.example.com`, audience `attenuo`, a 20-character subject, an IdP URL, the user attributes `email`, `mfa` and two `roles`, agent names of 12 to 21 characters, a DPoP binding (`cnf.jkt`) on every token, times with a nine-digit fraction of a second, and the same capabilities on every hop. A constrained capability has one `one_of` constraint with two short values. No `may_act`, resource or run limit is set; each would add bytes. Signing input in bytes:

| Depth | 1 cap | 5 caps | 10 caps | 20 caps | 50 caps |
| --- | --- | --- | --- | --- | --- |
| 1, plain | 1,328 | 1,539 | 1,844 | 2,420 | **4,280** |
| 1, constrained | 1,464 | 2,115 | 2,953 | **4,639** | **9,827** |
| 2, plain | 1,672 | 2,093 | 2,704 | 3,856 | **7,576** |
| 2, constrained | 1,944 | 3,245 | **4,923** | **8,293** | **18,669** |
| 3, plain | 2,016 | 2,648 | 3,564 | **5,292** | **10,872** |
| 3, constrained | 2,424 | **4,376** | **6,892** | **11,948** | **27,512** |
| 5, plain | 2,701 | 3,755 | **5,281** | **8,161** | **17,461** |
| 5, constrained | 3,381 | **6,635** | **10,828** | **19,255** | **45,195** |
| 8, plain | 3,747 | **5,432** | **7,875** | **12,483** | **27,363** |
| 8, constrained | **4,835** | **10,040** | **16,749** | **30,232** | **71,736** |

Bold is over AWS's limit of 4,096 bytes. An approval token is 649 bytes. The largest of these are also over 16 KiB, the longest token `attenuo connect` accepts (`crates/attenuo-cli/src/connect.rs`).

The most capabilities per hop that fit, in 4,096 bytes and, with a quarter to spare, in 3,072:

| Depth | Plain, 4,096 | Constrained, 4,096 | Plain, 3,072 | Constrained, 3,072 |
| --- | --- | --- | --- | --- |
| 1 | 47 | 16 | 30 | 10 |
| 2 | 22 | 7 | 13 | 4 |
| 3 | 13 | 4 | 7 | 2 |
| 5 | 6 | 1 | 2 | 0 |
| 8 | 1 | 0 | 0 | 0 |

An agent granted ten constrained tools that delegates once is over the limit. The first draft said the limit would bite only deep chains; the review was right that it bites ordinary tokens. These measurements were the gate for the decision below: had realistic tokens fitted in 4,096 bytes with a quarter to spare, option A would have stayed possible on AWS. They do not. The maintainers read the agent with ten constrained tools that delegates once (4,923 bytes) as a realistic one, under the owner's accepted answer to question 1. So the gate is decided ("Tokens on AWS" below).

The other messages the keys sign, context framing included (`attenuo-token` and `attenuo-audit` tests):

| Message | Bytes |
| --- | --- |
| Self-test; secret material | 53; 28 |
| Checkpoint: of the default chain; largest | 149; 225 |
| Prune anchor: of the default chain; largest | 230; 397 |
| Checkpoint delivery row, largest (Postgres) | 287 |
| Key ceiling row, largest (Postgres) | 210 |
| Record of the digests in force (Postgres): no tenant; one tenant | 535; 876 |
| `ou_sig`, depth does not matter: 1, 10, 50 plain capabilities | 476; 863; 2,690 |
| `ou_sig`: 1, 10, 50 constrained capabilities | 578; 1,695; 6,850 |
| Statement for a token broker ([ADR-0046](0046-per-user-upstream-credentials.md)): 1, 3, 8 agents | 535; 626; 858 |

The record of the digests in force grows with the number of tenants and passes 4,096 bytes at 19 tenants with 12-character names. `ou_sig` covers the user and every capability of hop 0, so it grows with them; it is always smaller than the token that carries it. The statement for a token broker holds no capability. It grows with the names of the agents and with the broker's `assertion_audience`, which may have 2,048 bytes, so no check keeps it under 4,096 bytes when the key service signs it. A delegated key signs it as it signs a token, without a limit. The certification statement of a delegated key is 263 bytes with the names of a small deployment and 351 with the longest tenant and node name of letters, measured on 2026-12-23 when it was built.

Update 2026-12-24: from schema 25 on, the record of the digests in force no longer grows with the number of tenants. It signs one digest for all of them, and its message has at most 937 bytes ([tenancy design](../design/tenancy-enable-and-import.md), section 4.14). So AWS KMS can sign it at any number of tenants, and the sentence under "Rate limiting and priority classes" that this record is not bounded no longer holds.

### Options

- **A. The key service signs every token** (ADR-0035 option A, what Vault does).
- **B. Delegated token keys.** Each node makes a short-lived Ed25519 key in memory, has the KMS key sign a statement certifying it, publishes it as an ordinary JWKS entry ahead of use, and signs tokens, `ou_sig` and approval tokens with it locally. The KMS key signs the certifications and the audit chain.
- **S. Make tokens smaller** so they fit every backend: for example a hop whose set equals its parent's written as a marker instead of the full set, or capability sets by reference.
- **K. A separate KMS key for the audit chain**, which can be combined with A or B.

### A against B, honestly

What B removes: the size limit (signing is local), the quota (one KMS signature per key lifetime per node, plus checkpoints), per-token latency, per-signature cost, and the coupling of token load to the audit chain. What it changes for verifiers: nothing; the delegated key is an ordinary `OKP` entry, and revocation is already bounded by token lifetime and leases.

What B costs: a usable signing key in memory for its lifetime. What an attacker who reads the host's memory gains under each:

- **Under A**: while on the host, the ability to ask the KMS to sign anything (as under B). The cloud credentials (temporary, an hour by default for STS and GKE tokens), usable off the host until they expire unless the key policy restricts where they may be used; every use logged by the KMS. The DPoP nonce and subject digest keys. While on the host, it can also serve a JWKS of its choosing to verifiers that fetch it.
- **Under B**: all of that, plus the delegated private key, usable offline and unlogged until the key leaves the JWKS (its lifetime plus the longest token lifetime plus verifiers' JWKS cache time).
- **In both**, attenuo's own enforcement points check the signature of a token, that its leases are alive, and that its chain is the one they were issued for (`crates/attenuo-server/src/authz/pipeline.rs`), whichever key signed it. So a token minted outside attenuo for a chain it did not issue is refused (`lease_unknown`, `chain_not_issued`), unless the attacker also writes the store. That is the same under A and under B, so it is no difference between them. The gap between A and B is how long a copied ability to sign lasts away from the host, and whether the KMS logs each use of it. A withdrawal of the delegated keys closes it early: it ends every token signed with them (item 14 of the [amendment](#amendment-the-delegated-key-in-the-server)).

So B gives up "every token is in the KMS log" and "nothing signs offline after eviction", for a window of about one key lifetime. With a key policy that pins the credentials to a network source, A is clearly stronger; without one, the two are close, and A is still logged.

Cost (unverified estimates from the vendors' pricing pages on 2026-12-09): AWS KMS bills $1 per key per month and its pricing example prices ECC signing at $0.15 per 10,000 requests, with no free tier for asymmetric calls ([AWS KMS pricing](https://aws.amazon.com/kms/pricing/)); Google Cloud KMS bills about $0.06 per software key version per month and $0.03 per 10,000 cryptographic operations ([Cloud KMS pricing](https://cloud.google.com/kms/pricing)). At a sustained 100 exchanges per second, A costs about $3,900 a month on AWS and $780 on GCP; at 1,000 per second, ten times that. B costs a few signatures an hour. The audit chain at 1,000 calls per second and `checkpoint_every` 1,000 is one signature a second: about $39 a month on AWS.

### S, honestly

S helps every backend and every verifier (smaller headers, less to parse) and would let A carry ordinary tokens on AWS. But the chain's covering check needs each hop's set, so S changes the token format for both SDKs, third-party verifiers that read `chain`, the proxy's cache and the Lean differential cases' inputs, and a format change is a one-way door. It is not rejected for "suiting one backend": it is a real option whose value does not depend on KMS. It is kept out of this ADR because B solves the KMS problem without touching verifiers, and S should be judged on its own merits with the PR 1 measurements in hand (open question 2).

### K, honestly

A separate KMS key for the audit chain gives: a key policy and even an account of its own (the team that owns audit integrity need not be the one that runs the token service), a KMS log whose count of `Sign` calls is exactly the count of checkpoints and anchors, and independence from token load. It costs one more key and one thing verifiers must learn: **the audit key must not be published in the token JWKS**, or anyone allowed to sign with the audit key could mint tokens that any JWKS-only verifier accepts. So it is published in its own set (`/.well-known/attenuo-audit-keys.json`). `attenuo audit verify --jwks` and the Python SDK's `verify_export(checkpoint_public_keys=...)` already take any JWKS or `kid` map, so they need no code change, only the right set; the server's `CheckpointKeys` and `check_external_audit_kids` read the audit set.

### Decision

- **The audit chain is signed directly by a KMS key (A) on every backend.** Checkpoints (at most 225 bytes) and anchors (at most 397) are small, and about one a second at full load. A separate audit key (K) is recommended and optional; without it the issuer's KMS key signs the chain.
- **Tokens use delegated keys (B) on AWS KMS and GCP KMS.** On AWS, A for tokens with Ed25519 is refused: whether a token can be signed would depend on its size. A with ES256 is a planned step ("Tokens on AWS" below). On GCP and PKCS#11, A for tokens stays available as `token_signing = "direct"` for deployments that want every token in the KMS log and have a low token rate; the default is `"delegated"`.
- **Vault keeps A** as it is. Delegated keys may be offered for Vault later with no new design.

### Tokens on AWS

On 2026-12-22 the owner accepted the recommended answers as a whole, question 1 below (delegated keys on AWS) among them. That covers this point only; the ADR stays `proposed`. The vendor facts here were read on 2026-12-22 from AWS's pages, unless another date is given.

**On AWS the KMS key certifies a token key that lives for one hour, and that key signs the tokens.** This is the default for its own sake, not only because of the size limit:

- **The quota is shared.** `Sign` with elliptic-curve keys has a default quota of 1,000 requests per second for each account and Region, over all such keys and everyone who uses them ([request quotas](https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html)). With direct signing, another team's use can stop minting, and attenuo's tokens can stop theirs.
- **The audit chain comes first.** Its checkpoints use the same quota, and every tool call depends on them. With delegated keys no token load is in front of them.
- **The cost.** $0.15 for 10,000 signatures ([pricing](https://aws.amazon.com/kms/pricing/)) is about $3,900 a month at a steady 100 tokens per second.

**What an organisation that wants no signing key outside the HSM gets:** the certifying key never leaves the KMS; every audit checkpoint is signed by a KMS key; the certification of each token key is one entry in the KMS log and one record in the audit log; and taking the role away stops new token keys.

**What it does not get:** single tokens are not in the KMS log, and a token key is in the server's memory. Whoever copies that memory can sign tokens offline, with no log entry. Those tokens verify for as long as the key is trusted: until its `not_after`, plus the longest token lifetime for which it stays in the JWKS, plus the time a verifier caches the JWKS. attenuo's own enforcement points hold every token to the lease store: they refuse one whose lease is not there, and one whose chain is not the chain its leases were issued for. So at those points a copied token key gives no user, agent or grant that attenuo did not issue; with a chain that attenuo did issue it is good while the leases of that chain are live. A withdrawal of the keys ends every token signed with them. A verifier that checks only the JWKS follows a withdrawal when it reads the JWKS again. A shorter `delegated_key_lifetime_seconds` makes the window shorter; it does not close it.

**Why not sign a digest.** AWS KMS signs a digest with an Ed25519 key only as Ed25519ph (`ED25519_PH_SHA_512`), and hashes the digest once more itself ([Sign](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html)). JOSE has registered only pure `Ed25519` ([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html)), so no standard JWT library would verify such a token. Smaller tokens (S) do not solve it either: a token still grows with its depth and its capabilities.

**Direct signing on AWS is a planned step.** The recommended answer to question 4 had been to wait until a customer needs ES256. The owner then asked for long-term choices and no short first versions, so it is planned instead. The owner confirmed it on 2026-12-24 by accepting ADR-0047. ES256 has none of these limits: the KMS signs a 32-byte digest whatever the size of the token, and JOSE libraries know the algorithm. It is plan PR 13, opt-in, last in the plan, with its design in [ADR-0047](0047-tokens-signed-with-es256.md). The audit chain can stay Ed25519 there, as its messages are small. What the step costs is in section 1 (E1). It also keeps the quota, the cost and the per-token latency above, which is why it is not the default.

**Until then the strict route on AWS is CloudHSM through PKCS#11** (plan PR 10, `token_signing = "direct"`): pure Ed25519 for messages of up to 16,000 bytes. It has two limits of its own: the mechanism is AWS's own (`CKM_CLOUDHSM_EDDSA`), and it works only on `hsm2m.medium` clusters in **non-FIPS** mode ([mechanisms](https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-mechanisms.html), the page as of 2026-12-06). It is not tried yet. An organisation that must use FIPS mode has no direct route on AWS before PR 13. **Not built** (2026-12-23): step 10a refuses `mechanism = "cloudhsm_eddsa"`, because the number of that mechanism could not be read from a source of AWS, and such a key seems to be described in another form than PKCS#11 3.0 gives. It is part of step 10b, so today there is no strict route on AWS.

### The delegated key

- Made by `ring` at start and at each rotation; lifetime `delegated_key_lifetime_seconds`, default 3,600, at most 86,400.
- The [amendment](#amendment-the-delegated-key-as-built) of 2026-12-23 fixes the statement, the two sets of keys and the times that this list leaves open.
- Certified by the KMS key: the KMS signs the framed statement `attenuo-delegation-v1 || kid || public key || not_before || not_after || node id` (a reserved context, refused to other callers as `attenuo-signer-` contexts are). The statement and its signature go into the audit log as a record (`kind` `admin`, tool `issuer.delegated_key`) and into a published list (`/.well-known/attenuo-key-certificates.json`). Verifiers do not check it; auditors can confirm every key in the JWKS was certified by the KMS key, and an SDK option to require it can come later.
- Published before use: the next key is made, certified and listed at least `jwks_publish_ahead_seconds` (default 300) before it signs, so verifiers with a cached JWKS have it. A key stays listed until its `not_after` plus the longest token lifetime.
- Held in the store, not only in memory: the listed public keys and certifications are a table of the lease store, so the JWKS survives a restart and a failover shows the old leader's keys. A new leader makes and certifies its own key at takeover and signs with it at once (verifiers that do not refetch on an unknown `kid` may refuse its first tokens: a cost of failover, stated in the guide).
- The DPoP nonce key and the subject digest key keep coming from one KMS signature (`secret_material`), which needs determinism (section 5). Fallback when the backend is not deterministic: `secret_material_path`, a 32-byte random secret in a file (0600), the same on every node.

### Amendment: the delegated key as built

Made on 2026-12-23 in PR 3a of the [plan](../design/kms-signer-plan.md#pr-3-delegated-token-keys-security-review), in `attenuo-token`. The store table came in PR 3b and changes no decision of this section: `delegated_keys` keeps the certificate of every key, the withdrawn ones too, and a withdrawal is a mark that the authority does not sign. What the server does with these keys is in the [next amendment](#amendment-the-delegated-key-in-the-server). No setting turns them on, so no running server uses a delegated key yet. "The authority" is the KMS key that certifies token keys. This replaces what "The delegated key" says on these points:

1. **Two sets of keys.** Tokens verify under the token set: the delegated keys and the keys of `previous_key_paths`. The audit chain verifies under the audit set: the authority and the keys of `previous_key_paths`. An issuer is made for one of the two ways to sign tokens and does not change over. In one that uses delegated keys the authority is never in the token set, also before the first key is made and after one was withdrawn, so it is not in the JWKS for tokens (section 7) and a token it signed is refused. The one exception is a change from direct to delegated signing with the same KMS key, for which a later step trusts the authority's earlier tokens for as long as they can live, and no longer. A delegated key is never in the audit set. It signs tokens, `ou_sig`, approval tokens and the statement for a token broker ([ADR-0046](0046-per-user-upstream-credentials.md#3-the-exchange)), and never a checkpoint, an anchor, a record of the digests in force or a certificate, and the server's secret is never made from it.
2. **The statement.** The KMS signs `attenuo-delegation-v1`, framed as every detached signature is (the length of the context in four bytes, the context, the payload). The payload is RFC 8785 canonical JSON with exactly `iss`, `tenant`, `node`, `kid`, `x` (the 32 bytes of the public key, base64url), `not_before`, `not_after` and `verify_until` (whole seconds). `iss`, `tenant` and `verify_until` are new against the list above. Without the first two a certificate would also hold for another issuer or tenant that shares the KMS key. With the third the KMS signs how long the key is trusted, so the store cannot make that longer, and whoever reads the published certificate can see it. Contexts that start with `attenuo-delegation-` are reserved. The signature is of the audit class (section 3). A certificate is accepted only in this one spelling, with a `kid` that is the key's, a key that is not weak, a `not_after` after `not_before` and a `verify_until` not before `not_after`.
3. **How long a key verifies.** `not_before` and `not_after` say when the key may sign. It verifies until `verify_until`: `not_after` plus the longest lifetime of a token or an approval at the time the key was made. The server's own verifier refuses the key from then on, for tokens and for `ou_sig`, so there a timer that does not run leaves no key trusted for longer. Whoever verifies with the JWKS trusts what it lists, so the JWKS leaves the key out by the same time. `ou_sig` needs no longer time than that, since no token lives longer than the root token it comes from. The issuer signs no token or approval that expires after the key's `verify_until`: when a lifetime was made longer in the configuration while the key is in use, it is cut to that.
4. **Signing outside the time.** The issuer refuses to sign a token before the key's `not_before` or from its `not_after` on. When the next key cannot be made, minting stops then with `signer_unavailable`. The old key never signs longer, and the KMS key does not sign tokens in its place.

A key of another node, or an older one, is trusted only with a certificate that verifies under the authority, or under an earlier authority that the caller names for this check. A key can be withdrawn before its time, and the issuer then trusts it for nothing again. The answer to a private key that may be known to someone else is to withdraw every delegated key, since a token of one can be exchanged for a token of another.

### Amendment: the delegated key in the server

Made on 2026-12-23 in PR 3c of the [plan](../design/kms-signer-plan.md#pr-3-delegated-token-keys-security-review), in `attenuo-server`. It is built for the `default` tenant, on a SQLite store and on the experimental Postgres store with its leader lease, and no setting reaches it: every section refuses `token_signing = "delegated"`. It replaces what "The delegated key" says on these points:

1. **The order of a new key.** The key is made in memory, the authority certifies it, the audit record is written, the certificate is stored, the key is listed, and only then does it sign. A step that fails ends the attempt. So every token is signed by a key that has a record and a row, and a key that was recorded and never stored signed nothing. The private key is in the memory of the process that made it and nowhere else.
2. **The record** has the tool `admin.keys.delegate`, next to the other changes of keys (this ADR first called it `issuer.delegated_key`), and the subject `urn:attenuo:token-keys`, since no operator asked for it. Its arguments are the whole certificate, with its signature, so the digest in the record names the very certificate that is stored and published.
3. **A start makes a key and signs with it at once.** There is nothing else that could sign. A verifier that keeps the JWKS and does not fetch it again for a `kid` it does not know may refuse the first tokens after a restart. A start whose first key cannot be certified, recorded or stored is refused, as a start is today that cannot reach the key service. There is one exception, in item 25.
4. **The change of keys.** The next key is asked for two times `jwks_publish_ahead_seconds` before it is used, so an outage of the key service shorter than one of them changes nothing for anybody. It takes over 30 s before the end of the old key, and its `not_before` is 30 s before that. A request takes the time once, and is then never outside the times of the key it gets. A key that is made late is used at the time that was planned, or at once when that has passed. A clock that was set to a time outside the key's gives a new key at once.
5. **When no next key can be made** the attempt is made again after 2 s, then after twice as long each time, up to 60 s. The old key signs to its `not_after` and no longer. From then on a request for a token is answered `503` `signer_unavailable`.
6. **What is published.** The JWKS is made from the keys that are trusted when it is asked for, once for all who ask in the same second. It and the list of certificates may be kept for half of `jwks_publish_ahead_seconds`, and never past the end of a key in them. The list is `/.well-known/attenuo-key-certificates.json`, of the format `attenuo-key-certificates-v1`, and has the certificates of the keys in the JWKS and no others.
7. **What a start trusts.** The certificate of each row in force is verified again, with the authority or with a retired key that `previous_key_paths` lists. A row that does not verify is left out with a log line, and the others go on. A retired authority is trusted for no certificate whose `not_after` is more than 86,400 s, the longest lifetime of a key, after the authority was changed, so whoever kept it cannot have keys trusted for as long as its file is listed. That is a limit for certificates only: a token that the retired authority signs itself is trusted for as long as its file is listed, as with every retired key. The time of the change is the earliest time of a certificate that the authority in use signed and that was not withdrawn. An authority that is used again after another one counts from its first use, so what the one in between certified may be refused at once, and its clients have to get new tokens. The key history of plan PR 4 will say the time exactly.
8. **Rows that cannot be read** do not refuse a start. The server then trusts none of them, makes no key and signs no token, says so in the log and in `/readyz`, and reads them again until it can. It fails closed for signing and for trust. It does not refuse the start, because the way out of a damaged table is a withdrawal, and a server that does not run cannot make one.
9. **A delegated key in `previous_key_paths`** refuses the start, whatever became of its row. As a retired key it would be trusted with no end, and for the audit log too.
10. **A token of a key past its `verify_until`** is refused as `invalid_token` (`invalid_grant` at `POST /token`), not as an expired one: its key is not trusted any more, so nothing the token says was verified, its expiry neither. `POST /admin/policies/simulate`, the one way that takes an expired token, refuses it too.

11. **On a cluster only the leader has the list.** A standby answers its public documents with `503 not_leader`, as every other route, so a key can only be read from the node that signs, and that node lists a key before it signs with it. There is no second copy of the list that could be behind. A client that reaches a standby gets no list rather than an old one. A new leader reads the rows of the database during its takeover, after its promotion is recorded and before it serves, so its first answer lists the keys of the leader before it. It makes a key of its own there, at its own epoch, with the name `leader-<epoch>` in the certificate, and signs with it at once, as a start does (item 3). It waits for that at most 10 s and never past half of the time the takeover has left, so these 10 s do not have to fit beside the other limits of a takeover, and a takeover does not fail for it: a node without a key takes the tokens that were issued, once it has read the rows, which is more than no node does. Until it has read them it refuses the tokens of delegated keys as `invalid_token` (items 8 and 24), and `/readyz` says so, also with direct signing and while the read is slow and has not failed.
12. **A node that lost the lead signs nothing more.** Three things bound its last key. Its own clock ends its lease before another node can lead, and from then on it answers `503 not_leader`; within about a second, or once a signature it waits for has come or failed, it also drops the private key and the certificates from memory. A node with direct signing that lists keys of before (item 15) drops them the same way. The database refuses every write of its epoch, so it can neither record nor store a new key, nor the lease of a token. And for whoever holds a copy of the key, the certificate: nothing it signed verifies after `verify_until`, and a withdrawal on the new leader ends it at once.
13. **A keys reload keeps what the new set still vouches for.** The certificates of the store are verified against the new authority and the new list of retired keys, as at a start (item 7). A key in use goes on until its time when its authority is still listed, and the next key is made under the new authority at once and not at the end of the old one. It is listed for `jwks_publish_ahead_seconds` before it signs. When its authority is not listed any more, the key in use goes too, and a new one signs at once. A retired key that was a delegated one refuses the reload (`key_file_delegated`), as it refuses a start (item 9). A key that is being certified while the reload is made is thrown away.
14. **The withdrawal of all keys** is a member of the keys reload, `withdraw_delegated_keys`, and is made first. It needs neither the configuration nor the key service nor a checkpoint, because they may be what is broken, or what the thief holds. The keys leave the memory of the node, the store marks its rows, those that cannot be read too and those of item 22, and then the audit record `admin.keys.withdraw` is written, with the keys that were in force up to an hour before and those the store marked. It only takes trust away, so it stands when its record cannot be written, as the revocation of a lease does. Its record may use the checkpoint slack of [ADR-0035](0035-external-signer.md) when it took a key away, and is appended as any other record when it found none. For a caller whose rights are those of a tenant the record comes first and has to succeed, as for the other drops of a key. When the store does not take the withdrawal the answer is `503` `delegated_keys_not_withdrawn`; that node trusts none of the keys from then on, makes none, and tries again until the store takes it or its term ends. A keys reload that is refused after the withdrawal is answered with a `200` that has the refusal beside the withdrawal: with an error in its place a caller would read that nothing was done.
15. **A change back to direct signing.** The server that is started with `token_signing = "direct"` reads the rows in force. It lists those keys and takes their tokens until their `verify_until`, and it can withdraw them. It makes no key.
16. **Starts do not make the list grow without a bound.** Every start and every takeover adds a key that stays listed for about the lifetime of a key and of a token. When more than 128 keys are in force above what the ordinary rotation has at a time, a start or a takeover that has no key to go on with waits for its first one, until the rate of new keys is at most 128 in the time a key is listed. That is one in 36 s when no token or approval lives for more than 15 minutes, so a server that starts once or a few times never waits, and the list has at most the ordinary number and 256 more. The first key of a start is free before that, since a server that signs nothing after a crash would be worse. The next key in turn never waits. While it waits the server runs, takes tokens, answers `503` `signer_unavailable` to a request for one, shows `waiting` in `/readyz` and logs an error with the number of keys and the seconds. A withdrawal makes room at once. A configuration whose ordinary rotation alone would list more than 512 keys is refused at the start.
17. **A `kid` that has a row already.** An insert that answers that the row is there, or that ends in an error that may have come after the commit, is followed by a read of the row. With the very same certificate, not withdrawn, the step goes on. With another one the key is refused and a `deny` with the reason `token_key_conflict` and both certificates is recorded.
18. **A tenant that is retired** has its keys withdrawn in the same step of the store that retires its name, so no rule of a server that comes later has to remember it.
19. **`attenuo tenant import` does not copy the certificates.** They name the issuer of the source and the tenant `default`, so the target can trust none of them. The command refuses a source that holds rows, until the operator names a file for them (`--delegated-keys-out`), since the audit records that are copied name a digest of these certificates and no other place has them.
20. **How many rows there are.** This is a calculation and nothing was measured. With the defaults a new key signs every 3,540 s, so a tenant makes 8,909 rows a year, and 2,000 tenants make 17.8 million. A row is a certificate of about 400 bytes and the columns beside it, with its two index entries about 700 bytes and never more than 1 KB as long as the issuer URL is short. That is 12 to 18 GB a year for all of them, next to one audit record and one signature of the authority for each. **Decided:** a row may go when its `verify_until` is past by a day, it was never withdrawn, and the audit record of its key was pruned with the certificate in the archive, since the row is there to say what the digest in that record stands for. A withdrawn row stays: it is what tells a known key from a retired issuer key (item 9), and there are few. **No archive has a certificate today.** The archive of a prune is an export of the audit log, and the export formats 2, 3 and 4 have three kinds of lines: the header, the entries and the checkpoints. The entry of a new key has the digest of its certificate and not the certificate, and in a sealed entry ([ADR-0040](0040-customer-held-encryption-keys.md)) not even the digest can be read without the customer's key. So no row may go yet, and none can: the guard of the table refuses every delete, the schema's owner's too. The work on the prune has to add four things. A line for certificates in the export, which is a new format version, since a reader refuses a kind of line it does not know. A check in the verifiers (`attenuo audit verify` and both SDKs) that each entry of a new key has its certificate and that the digests agree; for a sealed entry the `kid` and the seq have to stand beside the certificate, outside the envelope. A look into the archive by the prune itself, or by the server that wrote it: the store is told the digest of the file and has not read it. And a migration that lets the prune, and nothing else, delete such rows, with the step on both stores. A key lifetime of a day makes 24 times fewer rows until then.
21. **What A and B are compared by.** "A against B" and "Tokens on AWS" above now say what attenuo's own enforcement points check of a token under either of them: its signature, that its leases are alive, and that its chain is the one they were issued for. So these checks are no point for A or for B, and the comparison rests on the keys. Under A a token takes a request to the KMS, which logs it, for as long as somebody can make such requests. Under B a copy of the token key signs without the KMS until the key's time is up. The times of its certificate bound that, and a withdrawal (item 14) ends it at once at attenuo's enforcement points, and at a verifier that checks only the JWKS when it reads the JWKS again. The decision stands: a shared quota and the size of a token are reasons for B that this does not touch.
22. **A withdrawal goes by the clock of the server, and by what the node knows.** The store marks the keys that were in force up to an hour before the time it is told. With a clock that is far ahead no key is in force by that time. So a node keeps in mind each row that it read or made in its term, for as long as the key had left and one hour, counted by the time that passed and not by the clock. When it reads a row again with another clock, the longer of the two times counts. When one of these ended more than an hour ago by the clock, the withdrawal is made as of the end of the first of them, so the store marks them all in its one step. The mark then has that earlier time, and the audit record has the time of the clock. A node that was started with such a clock has read no row, and cannot know of any: when a withdrawal marks no key, the answer says so with the time, in `warnings`.
23. **Work of a term that ended changes nothing.** A step of the thread and a withdrawal ask once more, when their turn comes, whether their term is the one served or taken over now. A key that the KMS certified while the term ended is dropped before its record.
24. **A term begins with no delegated key in memory.** Another leader may have withdrawn the keys that a node knew when it led before. So a takeover drops them all before it reads anything, with direct signing too, and only the rows of the database bring keys back, those that are not withdrawn. When the rows cannot be read, none is trusted (item 8). A takeover that is refused later does not put them back. So a withdrawal has to be made once, on the leader of that time, and holds for every leader after it.
25. **With `[encryption]`** ([ADR-0040](0040-customer-held-encryption-keys.md)) the record of a new key is sealed under the customer's key, as any other record. The rows stay readable: a certificate holds a public key, names and times, and all of it is published. So while the customer's key cannot be used, no new key can be recorded and none is made. The key in use signs to its end, and the rows of before are read and trusted. A start is not refused then, since a server starts without the customer's key too: it has no delegated key, says so in the log and in `/readyz`, and makes one once the customer's key can be used again. A withdrawal needs no key and is made, without its record (item 14).

Not decided here, and refused until they are built: tenants with delegated keys of their own; and the key history of plan PR 4, with the overlap for tokens the authority signed directly before the change to delegated signing. **A condition of accepting the setting:** while delegated keys sign, the JWKS does not have the authority, so the public key that verifies the audit checkpoints is published nowhere. No section accepts `token_signing = "delegated"` before `/.well-known/attenuo-audit-keys.json` (PR 4) publishes it. That document is served since step 4c of the plan; the key history is still to come.

## 3. The backend interface

### The trait stays; a core is extracted

`ExternalSigner` is enough for every backend. The parts of `vault_signer.rs` that are not about Vault move into `external_signer/core.rs`, in two steps (plan PR 2a and 2b): first a pure move with no behaviour change, then the behaviour changes below. The first draft claimed "no behaviour change for Vault" while also changing Vault's `429`; that was a contradiction, and the split resolves it.

```rust
trait Backend: Send + Sync + 'static {
    const NAME: &'static str;
    type Version: Clone + Eq + Display;
    /// What the backend can say about the key: every version it lists (Vault), or the
    /// versions the config names (AWS, GCP, PKCS#11), with "latest" resolved where the
    /// backend has one, for the pin rules and their messages.
    fn read_listing(&self, wanted: &Wanted<Self::Version>, by: Instant)
        -> Result<Listing<Self::Version>, SignerError>;
    fn sign_once(&self, version: &Self::Version, message: &[u8], by: Instant)
        -> Result<Vec<u8>, SignerError>;
    fn max_message(&self) -> Option<usize>;
}
```

`Wanted` is `Latest` or a list of named versions; `Listing` holds every version the backend reported and the latest, so Vault's messages ("Vault lists version 1 kid ..., version 2 kid ...") and `"latest"` keep working. The first draft's `read_versions(wanted)` could not express either. The trait as built differs in a few places, listed in the [plan](../design/kms-signer-plan.md) under PR 2a and PR 2b.

### Rate limiting and priority classes

Every signature has a class: **audit** (checkpoints and anchors, on which every decision and every operator record depends, and the delegated-key certifications) or **token** (tokens and approval tokens in direct mode, the self-test, the secret material at start).

- **A client-side rate limiter** in the core: a token bucket at `max_signatures_per_second` (required for AWS and GCP, default none for Vault and PKCS#11), set below the account's quota, with a reserved share for the audit class (default 20 percent, at least 2 per second). A token-class request that finds the bucket empty fails at once with `throttled`, `503 signer_unavailable` and `Retry-After: 1`; it never waits for the bucket.
- **Per-tenant rate shares**, not only concurrency: each tenant's token class gets `max_signatures_per_second / tenants` at least, with unused share lent out, as the in-flight shares work ([config](../reference/config.md)). One tenant cannot throttle the others or the audit class. The limiter is one for the connection, so the default tenant's signer, every tenant's and the platform chain's draw on the same rate.
- **The fail-fast window is per class.** A failure in the token class opens the token window only; checkpoints keep being asked. The audit class has its own window and probe.
- **`throttled` opens the window of its class.** The first draft said it should not; the review was right that this brings back the pile-up the window exists to stop (every queued caller waiting the full bound). With the client-side limiter, a throttle from the KMS means the account's quota is shared or the limiter is set too high; failing that class fast for 2 s and probing is the safer answer, and the audit class is not affected by a token-class throttle.
- **A message over the backend's limit** (`signer_message_too_large`; on AWS tokens are signed locally, and certifications, checkpoints, anchors, delivery rows and key ceilings are far below 4,096 bytes; the record of the digests in force is not bounded, see section 2) is refused before the call, is not a backend failure, and never opens a window.
- Vault's `429` becomes `throttled` in PR 2b, a behaviour change listed in the CHANGELOG.

### Health and `/readyz`

No health probes (a probe `Sign` costs quota and fills the KMS log). `/readyz` keeps `checks.signer`, with one more value per class (`checks.signer_audit`, `checks.signer_token`), without changing `ready`, and gains `checks.signer_credentials` (`ok`, `expiring`, `failing`) from the background credential refresh. `audit_unsigned_tail` already shows how close the log is to its bound.

### Per-backend mapping

**AWS KMS** (`[issuer.aws_kms]`):

- A "version" is a KMS key. Asymmetric KMS keys support neither automatic nor on-demand rotation; rotation is a new key ([rotate keys](https://docs.aws.amazon.com/kms/latest/developerguide//rotate-keys.html)). The config names keys by full ARN; aliases are refused. Multi-Region keys are refused: their replicas in other Regions sign with the same material under other key policies. They are recognised by the `mrk-` prefix of the key id (unverified; the live probe checks it).
- `region` must match `^[a-z]{2}(-[a-z]+)+-[0-9]+$`. The partition is taken from the ARN (`aws`, `aws-us-gov`, `aws-cn`), the ARN's Region must equal `region`, and the endpoint is derived from both (`https://kms.<region>.amazonaws.com`, and the China domain for `aws-cn`, unverified) unless `endpoint` is set.
- `GetPublicKey` returns a DER `SubjectPublicKeyInfo`, `KeySpec`, `KeyUsage` and `SigningAlgorithms` ([GetPublicKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html)). Required: `ECC_NIST_EDWARDS25519`, `SIGN_VERIFY`, `ED25519_SHA_512`, and exactly the 44-byte Ed25519 SPKI (prefix `302a300506032b6570032100`).
- `Sign` with the ARN, `RAW`, `ED25519_SHA_512`; the answer's `KeyId` must equal the ARN, its `SigningAlgorithm` must be `ED25519_SHA_512`, and `Signature` 64 bytes. A message over 4,096 bytes is refused before the call.
- Errors: `DependencyTimeoutException`, `KeyUnavailableException`, `KMSInternalException` (500, documented retryable) are `unavailable`; `DisabledException`, `KMSInvalidStateException`, `NotFoundException`, `InvalidKeyUsageException`, `InvalidGrantTokenException` and access denial are not retried. Unverified: the throttling error's type name and the JSON protocol headers (`X-Amz-Target: TrentService.Sign`, `application/x-amz-json-1.1`).

**Google Cloud KMS** (`[issuer.gcp_kms]`):

- A version is a `cryptoKeyVersion` number in the path: `key` = `projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>`, `key_version` a number (no `"latest"`), `verify_versions`. attenuo does not list versions, so it needs `viewPublicKey` and `useToSign` only.
- `endpoint` (default `https://cloudkms.googleapis.com`): the client forwards a bearer token, so only `https://` to a host under `googleapis.com` or a loopback address written as one (the fake) is accepted.
- `getPublicKey`: `algorithm` `EC_SIGN_ED25519`, `name` equal to the version, `pemCrc32c` correct, exactly the Ed25519 SPKI ([getPublicKey](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/getPublicKey)). `protectionLevel` logged; `protection_level` optionally pinned.
- `asymmetricSign` with `data` and `dataCrc32c`; `verifiedDataCrc32c` must be true, `name` equal to the version, `signatureCrc32c` matching ([asymmetricSign](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/asymmetricSign)). CRC32C by hand with RFC 3720 vectors.

### Amendment: the Google Cloud KMS backend as built

Built in direct mode ([plan](../design/kms-signer-plan.md), PR 8). Where it differs from the text above, or where that left something open:

- `token_signing` is required and takes `"direct"` only. `"delegated"` is refused by the check that every section shares, until PR 4 of the plan, and there is no default until then, so that no file changes its meaning. `delegated_key_lifetime_seconds` and `jwks_publish_ahead_seconds` are known and refused with it. There is no `audit_key` yet (plan PR 4) and no key for a secret from a file (section 5): a version that does not sign deterministically refuses the start.
- `max_signatures_per_second` and `credentials` are required. `verify_versions` is held to the pins like the signing version: a version that is not in `expected_kids`, or whose public key cannot be read, refuses the start and the reload. Google gives no public key of a version that is disabled or destroyed, so the runbook moves an old version's public key to `previous_key_paths` before the version is disabled.
- **Only a `401` gets a new access token**, not a `403`. Google answers `401` `UNAUTHENTICATED` for a token it does not take and `403` `PERMISSION_DENIED` for a right the account does not have, which no new token changes. When the metadata server hands the refused token out again, Google is not asked again.
- **Damage on the way** (a wrong `signatureCrc32c` or `pemCrc32c`, or `verifiedDataCrc32c` not true) counts as `unavailable`, so it is retried within `max_attempts`, which is one retry by default; each try takes a slot of the limiter. A checksum that is missing is a `bad_response` and is not retried.
- **The size of a message.** Google names no limit for Ed25519. HTTP `413`, or `INVALID_ARGUMENT` for a message longer than every one signed since the start or the last keys reload, is `signer_message_too_large`. It opens no window, and as the probe of an open one it closes it, since the service answered. The core got this case, since only the service can tell here.
- A redirect is a `bad_response`. The status word of Google's error is shown when it is one of the documented ones, and nothing else of an answer is.

**PKCS#11** (`[issuer.pkcs11]`, cargo feature `pkcs11`, off by default, Linux only):

- The vendor library is code loaded into the process. attenuo opens `module_path` once, checks the open file (regular, owned by root or the server's user, not writable by others), hashes it **from that descriptor** against `module_sha256`, and loads **that descriptor** (`/proc/self/fd/<n>`), so the file checked is the file loaded. A check by path followed by a load by path is refused as a design. Other platforms have no portable way to do this, hence Linux only.
- The key: `CKK_EC_EDWARDS`, `CKA_SIGN` true, `CKA_SENSITIVE` true, `CKA_EXTRACTABLE` false; public key from `CKA_EC_POINT` (32 raw bytes or a DER OCTET STRING of 32) and `CKA_EC_PARAMS` (edwards25519 OID or name; both seen with SoftHSM 2.6.1). `CKM_EDDSA` without parameters, or on AWS CloudHSM its own `CKM_CLOUDHSM_EDDSA` with NULL parameters. PIN from `pin_path`. A session pool; a call stuck in the library is abandoned at the bound and counted. Adds `cryptoki` (and `libloading`) only with the feature.

### Amendment: the PKCS#11 backend as built

2026-12-23, plan step 10a. The design above stands. What was decided when it was built:

- **What it does.** `token_signing = "direct"` for the issuer key of a server with one tenant. The HSM signs tokens and the audit chain. Delegated token keys, an audit key of its own, tenants and AWS CloudHSM are step 10b, and each is refused with a message that says so. `token_signing` and `mechanism` have no default, so that adding one later changes no config that exists.
- **One module for each process, for good.** A PKCS#11 library is initialized once for each process, keeps its state there, and the dynamic loader finds a library it has by the name it was given, which for a descriptor is a number that may be used again. So the first module loaded stays loaded, its descriptor stays open and it is never finalized. A keys reload uses it again after it has checked the file again; one that names another digest is refused and asks for a restart.
- **A refused PIN is tried once.** Tokens lock after a few wrong PINs. The process remembers a keyed digest of each PIN that was refused, across keys reloads, and does not send it again. An answer that leaves open whether the PIN was looked at counts as a refusal. For a PIN that worked before in this process, at most 3 such answers in a row are taken, at least 30 seconds apart, and then it counts as refused too: the PIN may have been changed at the HSM, and the module may say so in a code of its own. Only an outcome of the same PIN changes what is known of it, so another PIN in the file for a while gives it no more tries.
- **Threads, not only sessions.** A PKCS#11 call blocks and cannot be interrupted, so each call runs on a thread of the signer's own. A signer has at most two threads more than sessions. A call that is not back in time is given up with its thread and its session. While 8 threads are lost that way to a module, no new one is started, and once none is left every signature fails at once. The 8 are counted for the module and not for the signer, so keys reloads do not add to them. It is not the most that can be lost: the calls under way when the eighth is lost can hang too, so the bound is 7 and the live threads of all signers of the process. A cap on lost and live threads together would be exact, but a keys reload that comes while threads are lost could then get no thread for its first session, and that reload may be what helps. The threads that close the sessions of a replaced signer count as lost only when none of them has closed one for `timeout_ms`: a reload of a signer with many sessions would stop the tokens otherwise.
- **The audit log goes before the tokens.** All signatures of a server share the sessions. The audit log's calls are taken first, and with two sessions or more the tokens never use the last one. The exception is when only one session works, as right after a start or a restart of the HSM. The tokens use it too, and the audit log's call is the next one on it. When another session hung, that one is left to the audit log until a new one is open. A signature that waited until too little of its time is left is not asked for, while one that finds a free session always is. It ends as held back, like one the rate limit held back: no retry and no fail-fast window. So a slow HSM costs the tokens that are too many, and neither the audit log nor threads.
- **A lost session is a failed attempt.** The core asks again, with a slot of the rate limit. No signature that somebody asked for reaches the HSM without a slot.
- **A session is opened beside the signatures.** It takes about 30 calls into the module, and a signature three, so with an HSM on the network it can take longer than a signature may. The sessions belong to the signer and not to a thread. A thread that has nothing better to do opens, tests or closes one, at most two at a time and with a bound of 5 s, which is also what the first session of a start has.
- **A test signature tells what a failure was.** Modules answer for the sessions of an HSM that was restarted with codes that need not say so. Renewing every session after each failure would let one message that the HSM never signs, sent again and again, take the sessions from the audit log. So after a failure that may pass the other sessions are doubted and kept, and the session that failed signs the message of the issuer's self-test, which has a context of its own. A good answer ends the doubt, and nothing is opened. A bad one replaces that session, and tests of the oldest and the youngest say whether the others are gone too. This costs at most one signature more for each failure of an HSM that is well. These signatures take no slot of the rate limit and are in no metric.
- **A wrong signature is about its session.** Each signature is checked under the key on the thread that made it, and once more by the core, which refuses and counts a wrong one as before. The second check costs a fraction of a millisecond, and the core trusts no backend. The session that gave a wrong one is tested and the others are not doubted. After a second one it is replaced whatever its test said. When a new session does not sign with the key either, and no other does, the log says that the key was probably replaced.
- **Openings are paced.** While nothing works and a signature waits, the next session is opened 100 ms after the last could not be, whatever the reason. Some failures take no time at all, and each opening can be a login. Only a PIN that was read anew is tried without that pause. A signature with a short `timeout_ms` waits for less than 100 ms, and would miss the session that the new PIN opens; a shorter pause for all would let such a server ask an HSM that is away more often.
- **A lost login is lost for the process.** A module that believes in a login gets over it only when the process has no session, and a keys reload can leave two signers with sessions for a while. So a signer that finds the login gone has every other signer of the module test its sessions, and close them when none works.
- **A message the HSM refuses for its size is about that message.** It opens no fail-fast window, as with Google Cloud KMS, and the session it was sent on is neither tested nor doubted. The answer does not end a doubt either, since a module may give it without asking the HSM. `CKR_DATA_LEN_RANGE` says so. Every message is good data for Ed25519, so bad data or a bad argument is read the same way when the message is longer than every one signed since the start. Some modules may leave the operation open after a refusal, against the standard. The first session that shows it makes the signer test and replace each such session from then on, and keep the last one that works for the audit log, since no window slows down whoever sends the long messages.
- **The new session comes before the old one goes.** A token logs the user out when the application closes its last session. So one failed signature costs no login, and the PIN is not used, on a server with one session either. The exception is a module that takes the user for logged in when the HSM does not. It gets over that only when it has no session, so then all are closed before the next is opened: at once when the module says that the user is not logged in or hides the key, and otherwise after nothing has worked for a second.
- **An imported key is accepted**, with a warning, since moving the key file into the HSM is a way to keep the `kid`. `CKA_SENSITIVE` true, `CKA_EXTRACTABLE` false and `CKA_SIGN` true are required, and an attribute the token does not give is not read as good.
- **Linux with glibc only.** A static musl build cannot load a library, so the feature does not compile there, nor on another system. The release binaries are musl builds: whoever uses an HSM builds the server.

### Pins, rotation, signature checks

Unchanged from ADR-0035: `expected_kids` required for every KMS key, unpinned keys left out, weak keys refused, each signature checked by the core and again by the issuer. Pins cover the KMS keys (token-certifying, audit); delegated keys are not pinned by the operator, they are made by attenuo and certified.

### Retries, timeouts, failing closed

The bound stays 2,500 ms per signature. Retried within it: connection errors, timeouts, `5xx`, the documented retryable KMS errors, one CRC mismatch (GCP). Not retried: other `4xx`, a bad signature, a message too large, a throttle (the window decides). A `403` triggers one credential refresh, then one attempt. Everything else fails closed as with Vault.

## 4. Authentication without long-lived secrets

Credentials come from a source named in the config, with every path, role and URL in a named key. Nothing is guessed from `AWS_*` environment variables: an SDK-style chain can pick up a developer's static key where a role was meant. The core's credential provider is **one object per configured connection, shared** by the token signer, the audit signer and every tenant key on it, with one background refresh (single-flight: concurrent callers wait for the one refresh in progress). Today's Vault code builds a client, thread and window per tenant; the KMS backends do not, and the per-tenant rate shares sit on the shared limiter.

### AWS

`credentials = "web_identity" | "container" | "static"`, required.

- **`web_identity`** (IRSA and any OIDC workload identity): `web_identity_token_path`, `role_arn` and `sts_endpoint` (default `https://sts.<region>.amazonaws.com`; unverified for every partition) are config keys. The token file is read again at each refresh (projected tokens rotate). The call is `AssumeRoleWithWebIdentity`, which "does not require the use of AWS security credentials", answering `AccessKeyId`, `SecretAccessKey`, `SessionToken` and `Expiration`, default 3,600 s, minimum 900 ([AssumeRoleWithWebIdentity](https://docs.aws.amazon.com//STS/latest/APIReference/API_AssumeRoleWithWebIdentity)). It is sent as a `POST` with the parameters in the form body, so the token never sits in a URL. The documented answer is XML: a strict extractor of the four elements (one of each, no entities, bounded), fuzzed.
- **`container`** (EKS Pod Identity, ECS): `credentials_url` and `authorization_token_path` are config keys (EKS sets `http://169.254.170.23/v1/credentials` and a token file under `/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/`, per [Pod Identity](https://docs.aws.amazon.com/eks/latest/userguide/pod-id-how-it-works.html) and the [container provider](https://docs.aws.amazon.com/sdkref/latest/guide/feature-container-credentials.html)). Plain `http://` only to a loopback address or `169.254.170.2` and `169.254.170.23`, written as addresses. The answer's JSON field names are unverified.
- **`static`**: from files (`access_key_id_path`, `secret_access_key_path`), never the config file, with a start-up warning. For on-premises hosts.
- Refresh at two thirds of the lifetime in the background; `/readyz` `expiring` within 5 minutes of expiry, `failing` after.
- SigV4, its request type and the credential type move from `sink.rs` to `cloud/aws/sigv4.rs` and are shared with the S3 sink.

### Google Cloud

`credentials = "metadata"` (GKE Workload Identity Federation, Compute Engine, Cloud Run): `GET http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token` at the **literal address** only, as the Vault code refuses names for cleartext; the GKE metadata server answers there and tokens live an hour by default ([Workload Identity Federation for GKE](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/workload-identity)). The `Metadata-Flavor: Google` header and the answer fields are unverified. `external_account` (federation from outside GCP) is a later PR. Service account key files are refused.

### Egress now carries weight

The credential endpoints are link-local addresses, and the credentials they hand out can sign with the organisation's KMS key. A tenant's URLs (webhooks, JWKS URLs, upstreams) are held by `tenancy/egress.rs`, whose `is_public` treats `169.254.0.0/16` as non-public, so a tenant cannot reach them unless the operator lists that range in `egress_allow`. With a cloud signer configured, the server refuses to start when `egress_allow` covers `169.254.169.254`, `169.254.170.2` or `169.254.170.23`, or one of the IPv6 addresses `fd00:ec2::254`, `fd00:ec2::23` (AWS) and `fd20:ce::254` (Google Cloud). The platform's own URLs are not held by egress (the default tenant's config is the operator's), which the guide states.

## 5. Determinism, checked first

The self-test and `secret_material` need the backend to sign deterministically. Per backend, unverified: AWS KMS `ED25519_SHA_512`, GCP `EC_SIGN_ED25519`, and each HSM's `CKM_EDDSA` (an HSM may hedge its nonce, which RFC 8032 does not allow but a verifier cannot see). It is the first check of the live probe (plan PR 0). When a backend is not deterministic: the self-test's equality check is replaced by "both verify" for that backend, and `secret_material_path` becomes required, so nonce and digest keys come from a file. A backend that hedges is still usable for signing.

## 6. Configuration

```toml
[issuer.aws_kms]
region          = "eu-west-1"
key_arn         = "arn:aws:kms:eu-west-1:<account>:key/<key id>"   # certifies token keys
audit_key_arn   = "arn:aws:kms:eu-west-1:<account>:key/<key id>"   # optional; else key_arn
verify_key_arns = []                         # retired KMS keys still trusted
expected_kids   = ["<kid>", "<kid>"]         # every KMS key above, required
token_signing   = "delegated"                # the only value on AWS until ES256 (plan PR 13)
delegated_key_lifetime_seconds = 3600
max_signatures_per_second      = 50
credentials     = "web_identity"
role_arn        = "arn:aws:iam::<account>:role/<role>"
web_identity_token_path = "/var/run/secrets/eks.amazonaws.com/serviceaccount/token"
# sts_endpoint, endpoint, ca_pem_path, timeout_ms, max_attempts

[issuer.gcp_kms]
key             = "projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>"
key_version     = 1
audit_key       = "projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<audit>"   # optional; not built yet
audit_key_version = 1
verify_versions = []
expected_kids   = ["<kid>"]
token_signing   = "delegated"                # or "direct", the only value built yet
max_signatures_per_second = 50
credentials     = "metadata"

[issuer.pkcs11]                              # Linux, `pkcs11` feature only
module_path     = "/usr/lib/vendor/libhsm.so"
module_sha256   = "<hex digest>"
slot_label      = "attenuo"
key_label       = "attenuo-issuer"           # and/or key_id
mechanism       = "eddsa"
token_signing   = "direct"
pin_path        = "/etc/attenuo/hsm-pin"
expected_kids   = ["<kid>"]
```

Exactly one key source. Typed tables, not one `[issuer.external]` with a `backend` key: the keys differ per backend, and typed tables give exact parser errors and reference-config coverage.

**Tenants.** `[tenancy.aws_kms.tenants.<tenant>]` (`key_arn`, optional `audit_key_arn`, `expected_kids`), `[tenancy.gcp_kms]` (`key_ring`, `key_prefix`, per-tenant versions and pins), `[tenancy.pkcs11.tenants.<tenant>]`. They use the platform's credential provider and limiter (shared, above). `[issuer.aws_kms]` and `[issuer.gcp_kms]` are refused with tenancy on until their tenant PRs land.

**HA.** Every node needs `kms:Sign` (or `useToSign`) on the keys; they share the quota and the limiter's setting should be divided by the number of nodes that sign (one, with active-passive). Nonces survive a failover only when both nodes derived the same nonce key: with a deterministic backend and the same KMS key version, yes; across a rotation of that version, no, as [ADR-0035](0035-external-signer.md) and [ADR-0037](0037-postgres-and-high-availability.md) already say. The first draft overclaimed this.

## 7. Moving to a KMS, moving back, rotating on AWS

In every move below, first make the new audit key known to every node, as in [ADR-0047](0047-tokens-signed-with-es256.md) section 8, so that a standby that takes over in the middle can verify the newest checkpoints.

- **From a file key to a KMS key.** Put the file key's public key in `previous_key_paths` (so tokens and the audit chain it signed keep verifying), configure the KMS section, start or reload; the first delegated key is published ahead of use. The old public key stays as long as the audit log holds checkpoints it signed. Tested end to end with the fakes (plan PR 6).
- **Back to a file key.** Today `check_external_audit_kids` skips file keys, so a rollback that forgets the KMS public keys starts and breaks `audit verify` silently. Fix: a key history in the store (each `kid` that signed a checkpoint or anchor, with its source), and the start and reload refuse, for every key source, when a `kid` that signed as an external key is no longer trusted. A `kid` that only ever signed as a file key keeps today's behaviour (no check), so existing deployments are not refused.
- **Rotating on AWS.** Create a new key; add its ARN to `verify_key_arns` and its `kid` to `expected_kids`; reload every node; swap `key_arn` (and `audit_key_arn`); reload; put the old key's public key in `previous_key_paths`, so that the delegated keys it certified go on until their time; a day and the longest lifetime of a token later move it to `previous_audit_key_paths`, the audit-only list of plan PR 4 (an old `audit_key_arn` goes there at once). On AWS an Ed25519 KMS key signs the chain and certificates and never a token, so it is not to join the JWKS for tokens: in delegated mode a key of `previous_key_paths` that never signed a token directly is trusted for none (the key history of plan PR 4). Disable the old key only after it is listed, since whether `GetPublicKey` answers for a disabled key is unverified. Delegated keys need no runbook: they rotate themselves. A P-256 token key (`token_key_arn`, direct signing) has its own steps in [ADR-0047](0047-tokens-signed-with-es256.md) section 8.

## 8. Testing

- **Fakes** in the test tree (`tests/fake_aws_kms`, `tests/fake_gcp_kms`, with STS, container and metadata endpoints), over real HTTP and HTTPS with run-time keys; the AWS fake recomputes SigV4. They answer wrong signatures, wrong `KeyId` or `name`, wrong CRCs, throttling, `5xx`, slowness, expiry, redirects, and optionally hedged (non-deterministic) signatures.
- **A live probe (plan PR 0)** before the core is built, and **live smoke scripts** per backend after; both skip without credentials.
- **PKCS#11 in CI**: a software token. Whether SoftHSM2 or `kryoptic` ([kryoptic-lib](https://docs.rs/crate/kryoptic-lib/1.4.0/source/src/ossl/eddsa.rs)) supports Ed25519 in a form CI can build is unverified; if neither does, the PKCS#11 PR is testable only by its live script, and that decides whether it ships (open question 5). Answered on 2026-12-23: SoftHSM 2.6.1, as Ubuntu 24.04 packages it, has Ed25519, and CI runs the tests against it.
- **Emulators**: LocalStack's Ed25519 support is unverified and Google ships no KMS emulator that we know of. Neither is relied on.

## 9. Threats

Covered: the organisation's KMS key never on the host; revoking the role ends KMS signing at once; every KMS signature checked against a pinned key; weak keys refused; the audit chain signed only by the KMS key and independent of token load.

Not covered, plainly:

- **A compromised host can ask the KMS to sign while it runs**: certifications for keys of its choosing, checkpoints over a rewritten log. And it can serve any JWKS to verifiers that fetch from it.
- **Under delegated keys, a memory dump gives an offline, unlogged token key** for about one key lifetime plus token lifetime plus JWKS cache time. attenuo's own enforcement points take a token it signs only for a chain that attenuo issued and whose leases are alive, and a withdrawal of the delegated keys ends every token signed with them; a verifier that checks only the JWKS follows when it reads the JWKS again.
- **Cloud credentials are on the host**, usable off the host until they expire unless the key policy restricts the source (the condition keys to use are unverified here).
- **Who controls the cloud account controls the key**; pins stop a substituted key from being trusted, not from being asked.
- **Disabling or deleting a KMS key** stops certification and the audit chain, and stops every tool call once the log reaches its bound.
- **GCP Ed25519 keys are software-protected.** **PKCS#11 loads vendor code.**

What the KMS logs add: one entry per KMS signature, so with a separate audit key the count of `Sign` calls equals the count of checkpoints and anchors, and with delegated keys every token key's certification is visible. GCP logs `asymmetricSign` and `getPublicKey` as Data Access entries, which are off by default ([Cloud KMS](https://docs.cloud.google.com/kms/docs/audit-logging), [Cloud Logging](https://docs.cloud.google.com/logging/docs/audit); read on 2026-12-23), so there the count exists only once the operator has turned them on.

## 10. Unverified facts that can overturn a decision

| Fact | Threatens |
| --- | --- |
| Determinism of AWS `ED25519_SHA_512`, GCP `EC_SIGN_ED25519`, each HSM's `CKM_EDDSA` | The self-test and `secret_material` as designed; the fallback is ready |
| GCP `asymmetricSign` size limit (on 2026-12-23 the API reference named none for `EC_SIGN_ED25519`) | `token_signing = "direct"` on GCP |
| AWS Ed25519 `Sign` counted under the ECC quota of 1,000 per second (our reading of [request quotas](https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html)), and its latency | The limiter defaults; what direct mode with ES256 can carry on AWS |
| The number of `CKM_CLOUDHSM_EDDSA`, how CloudHSM describes an Ed25519 key, and that the mechanism signs attenuo's messages as its page says (not tried; the page was read as of 2026-12-06) | CloudHSM as the strict route on AWS until ES256 |
| GCP quotas: since 2026-02-16 (in force now) software usage is 6,000,000 tokens per minute per project and Region, 100 tokens per software `asymmetricSign` ([quotas](https://docs.cloud.google.com/kms/quotas)): verified; the per-Region scope for our projects is not | The limiter defaults on GCP |
| `GetPublicKey` on a disabled AWS key | The rotation runbook's order (kept safe by moving the public key first) |
| Ed25519 of a hardware HSM through PKCS#11: how it gives the attributes, whether it signs deterministically, how it reports a wrong PIN (SoftHSM 2.6.1 is the only token tried) | That `[issuer.pkcs11]` works with that HSM; `scripts/live-pkcs11-smoke.sh` is the check |
| `mrk-` prefix of multi-Region key ids, STS endpoints per partition, KMS JSON headers, throttling error name, container and metadata answer shapes | Validation rules; caught by the probe and the fakes would be wrong |

## Consequences

- Good, because the KMS signs the audit chain and the token keys with no change for token verifiers, and the audit chain no longer competes with token load.
- Good, because the AWS message limit, the quota, per-token latency and per-token cost no longer bound minting.
- Good, because the pin, fail-fast and wait rules are moved once into a core, with priority classes and a rate limiter every backend inherits.
- Bad, because a delegated token key lives in memory for about an hour, and tokens are no longer individually in the KMS log on AWS (and on GCP by default).
- Bad, because a checkpoint that cannot be signed still stops every tool call within about a thousand calls: the audit class is protected from token load and throttling, not from a KMS outage or a disabled key.
- Bad, because Azure and HSM-protected GCP keys, and tokens signed directly by AWS KMS, wait for ES256 (plan PR 13).
- Bad, because delegated keys add a store table, a JWKS built from it, and a certification record.
- Neutral, because `SignerErrorKind` gains `throttled` and Vault's `429` maps to it (unreleased).

### Confirmation

Each plan PR lists its tests and mutation checks ([plan](../design/kms-signer-plan.md)). Before acceptance, the PR 0 probe and PR 1 measurement must have run and their results replaced the matching rows of section 10.

## Open questions for the owner

1. **Delegated token keys.** Accept a key in memory for up to an hour (default) in exchange for no size limit, quota or per-token cost? Accepted by the owner on 2026-12-22: yes on AWS and GCP, with direct mode kept for GCP and PKCS#11, and planned for AWS with ES256 (section 2, "Tokens on AWS", and question 4).
2. **Smaller tokens (S).** Take up a token format change on its own merits after PR 1? Recommendation: only if PR 1 shows tokens near the 16 KiB cache limit or HTTP header limits; not for KMS.
3. **Separate audit key published apart from the JWKS.** Recommend it in the guide as the default setup? Recommendation: yes; it gives the audit chain its own policy, account and log count.
4. **ES256.** Start now? The recommended answer was "when a customer needs it". Changed on 2026-12-22 to a planned step, after the owner asked for long-term choices, and confirmed on 2026-12-24 by accepting ADR-0047, which has the design. It is plan PR 13, after the other backends.
5. **PKCS#11.** Ship it if no software token in CI supports Ed25519? Recommendation: ship only with a CI-testable token; otherwise keep the PR open until one is found or a customer provides test hardware. Answered on 2026-12-23: SoftHSM 2.6.1 supports Ed25519 (`CKK_EC_EDWARDS`, `CKM_EDDSA`), so the backend is tested with it in CI. No hardware HSM has been tried.
