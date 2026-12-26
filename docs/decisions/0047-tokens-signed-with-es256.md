---
status: accepted
date: 2026-12-24
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0047. Tokens can be signed directly by a key service with ES256: opt-in, one algorithm for each key, and a verifier never takes the algorithm from the token

## Context and Problem Statement

[ADR-0041](0041-cloud-kms-and-hsm-signers.md) has the KMS key certify a token key that lives for one hour in the server's memory. That is the default, and for most deployments the better choice. Some organisations do not allow it: their rule is that no key that signs tokens exists outside the KMS or an HSM.

attenuo signs with Ed25519 only, and that is what stops direct signing for them:

- **AWS KMS** signs at most 4,096 bytes with pure Ed25519, and an ordinary token is larger (4,923 bytes for an agent with ten constrained tools that delegates once).
- **Google Cloud KMS** signs Ed25519 with software-protected keys only, not in its HSM.
- **Azure Key Vault** does not name Ed25519 at all.

All three sign ECDSA over P-256 with SHA-256. The key service gets a 32-byte digest, so the size of the token does not matter. In JOSE that algorithm is `ES256`.

How does attenuo issue and verify ES256 tokens beside Ed25519 ones, without a way for a token to choose how it is checked, and what do verifiers have to do?

What is built is noted by step under More Information. Names marked *(proposed)* did not exist when this was written.

## Decision Drivers

- With direct signing on, no key that signs tokens is ever outside the key service.
- The algorithm comes from the key that is trusted, never from the token.
- A server that keeps its Ed25519 key issues the same bytes as before, and its verifiers need no change.
- A verifier that does not know ES256 refuses such a token. It never guesses and never skips the check.
- One implementation of each check, used by the server and the proxy; the two SDKs follow the same test files.
- The audit chain is not touched where it does not have to be.

## What the key services do

| Service | P-256 | What it signs | Form of the signature | Source |
| --- | --- | --- | --- | --- |
| AWS KMS | `ECC_NIST_P256`, `ECDSA_SHA_256` | A message of up to 4,096 bytes, or a digest (`MessageType` `DIGEST`) | DER | [Sign](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html), read 2026-12-22 |
| Google Cloud KMS | `EC_SIGN_P256_SHA256`, also under HSM protection | A SHA-256 digest | Not stated on the pages read | [Algorithms](https://docs.cloud.google.com/kms/docs/algorithms), page as of 2026-12-19; [asymmetricSign](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/asymmetricSign), page as of 2026-12-21 |
| Azure Key Vault | `ES256`, software or HSM keys | A digest the caller computed | Not stated on the pages read | [Key types and operations](https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys-details), page as of 2026-11-28 |
| PKCS#11 | `CKM_ECDSA` | A digest | Not read | [CloudHSM mechanisms](https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-mechanisms.html), page as of 2026-12-06 |

Two facts to plan with:

- **Quotas.** AWS allows 1,000 elliptic-curve requests per second for each account and Region by default ([request quotas](https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html), read 2026-12-22). Azure allows 2,000 in ten seconds for P-256 HSM keys, for each vault and Region ([service limits](https://learn.microsoft.com/en-us/azure/key-vault/general/service-limits), page as of 2026-11-16). A root token needs two signatures, an exchange one.
- **Google advises against P-256.** Its page labels `EC_SIGN_P256_SHA256` and `EC_SIGN_ED25519` "not recommended", because a quantum computer could break them, and names P-384 as the least to use until a post-quantum algorithm is possible. That applies to attenuo's Ed25519 keys in the same way (option B and D below).

## Considered Options

- A. ES256.
- B. ES384 (P-384).
- C. RS256 or PS256 (RSA).
- D. ML-DSA, a post-quantum signature.
- E. Leave direct signing to services that sign pure Ed25519 at any size.

### Why not B, C, D or E

- **B.** Every service above has it, and it costs the same work. P-256 is about as strong as the Ed25519 keys attenuo uses today, more JOSE libraries have it, and attenuo already uses ES256 for DPoP proofs and client assertions. P-384 is stronger against today's attacks, but a quantum computer breaks both. The rules below bind the algorithm to the key, so ES384 can be added as one more row if a customer must have it.
- **C.** RSA works everywhere, but a signature is at least 256 bytes instead of 64, in every token.
- **D.** This is where the long-term answer to a quantum computer is. It is not ready for tokens: the smallest signature is about 2,400 bytes, tokens travel in HTTP headers, and the SDKs' libraries do not all have it. AWS KMS already signs ML-DSA. It gets its own ADR when JOSE libraries support it, and it will fit the same rules.
- **E.** That leaves AWS CloudHSM in non-FIPS mode as the only strict route on AWS, and none in Azure or in Google's HSM.

## Decision Outcome

Chosen option: A, opt-in. Ed25519 stays the default for every deployment.

### 1. One algorithm for each key

A trusted key is a triple: `kid`, algorithm, public key. The algorithm is fixed by the type of the key: Ed25519 means `EdDSA`, P-256 means `ES256`. There is no setting that pairs them in another way.

To verify a token, attenuo:

1. finds the trusted key that the header's `kid` names, and refuses the token when there is none;
2. refuses the token when the header's `alg` is not **that key's** algorithm, before any signature is computed;
3. checks the signature with that key and that algorithm, and tries no other.

A token without a `kid` is tried under each trusted key whose algorithm the header's `alg` names. attenuo always writes a `kid`, so this is for tests and old tokens. Today the two SDKs take only the first Ed25519 key of the JWKS then; the Rust verifier tries each. From step 13a all of them follow this one rule.

So the header's `alg` can only make a token fail. `none`, the `HS` family and every other value name no key's algorithm and are refused. The list of keys comes from the server's configuration or from the issuer's JWKS, never from the token: a `jwk`, `jku`, `x5c` or `x5u` in the header is not read.

### 2. The keys in the JWKS

| Key | Members |
| --- | --- |
| Ed25519, as today | `kty` `OKP`, `crv` `Ed25519`, `alg` `EdDSA`, `use` `sig`, `kid`, `x` |
| P-256 | `kty` `EC`, `crv` `P-256`, `alg` `ES256`, `use` `sig`, `kid`, `x`, `y` (32 bytes each) |

- `kid` is made in the same way for both: base64url of the first 16 bytes of SHA-256 over the key's SubjectPublicKeyInfo. For P-256 that is the form with the uncompressed point.
- A reader takes a key only when `kty` and `crv` are one of these pairs. An `alg` member that says something else makes the key unusable. Keys of other kinds are skipped, so a later kind of key does not break the reader.
- A P-256 point is checked to be on the curve, by the crypto library.

### 3. The form of the signature

A JWS holds `R` and `S` as 32 bytes each, never shortened ([RFC 7518 section 3.4](https://datatracker.ietf.org/doc/html/rfc7518#section-3.4)). AWS answers DER, and others may too, so the conversion is part of each backend:

- **A strict reader for DER.** One sequence of two positive integers in their shortest form, and nothing after them. Each value is from 1 to `n - 1`, so it fits in 32 bytes; DER may put one zero byte before it as a sign. Anything else is a bad signature. It gets a fuzz target.
- **Low `S`.** For each valid ECDSA signature `(R, S)`, `(R, n - S)` is valid too, so anyone who sees a token can write a second string for it. attenuo always issues the one with the lower `S`, and its own verifiers refuse the other. Two things read the text of a token today, and both fail safe on another spelling: a DPoP proof holds the hash of the token it goes with (`ath`), so it does not match, and the cache of verified tokens misses. Leases, revocation and single use go by what is in the token. So this rule is a precaution, and other JOSE libraries that accept both do no harm.
- **Strict base64url.** For a token to have one spelling, its signature must have one too: no padding, no other characters, no unused bits in the last character. The SDKs decode more loosely today. From 13a they refuse any other spelling, for both algorithms.
- **The check before use.** As with every external signer, each signature is checked against the pinned public key before it leaves the server, after the conversion.

attenuo sends the key service the SHA-256 digest and never the message, for small messages too. So there is one path, and the content of a token does not reach the key service.

### 4. `ou_sig`

`ou_sig` is the second signature in a token, over the user and the first hop. It is made once, by the key that signs the root token, and copied through every exchange.

- Its message does not change, and `ou_sig_v` stays 3: that number describes the message.
- Its algorithm is that of the key `ou_kid` names, by the rule of section 1. It holds the same 64 bytes, base64url.
- After a change of the issuer key, a token may have an ES256 signature outside and an Ed25519 `ou_sig` inside, or the reverse. attenuo's Rust verifier (server and proxy) checks both, each with its own key. The SDKs do not check `ou_sig` today, and say so; that does not change here.
- `ou_sig` grows with the user's capabilities (up to 6,850 bytes measured), so on AWS it needs the digest as much as the token does.

### 5. Without deterministic signatures

A P-256 signature normally differs each time. Three things rely on equal signatures today ([ADR-0041](0041-cloud-kms-and-hsm-signers.md) section 5):

- **The self-test at start** checks that both signatures verify, and not that they are equal.
- **The secret for DPoP nonces and subject digests** cannot be made from a signature. `secret_material_path` *(proposed)* is required: a file with at least 32 random bytes, readable by the server only and the same on every node. This secret stays on the host. It cannot sign or change a token. The guide says so, because a reader of "no key outside the HSM" will ask. The change to this file happens once: DPoP nonces handed out before it are refused and asked for again, and the same subject has another digest in the audit log from then on.
- **An approval token is the same text in every answer.** The server keeps it in memory after it signed it once (KMS plan PR 11), so polls still show one token and cost one signature. It is signed again, and its text differs, after a restart, a failover or a keys reload, and when more than 1,024 are kept for a tenant and this one had to go. Each text is good for the same approval until it expires, as long as its key is trusted. The [HTTP API](../reference/http-api.md) promises "the same token" and is corrected in 13c.

### 6. Configuration on AWS

```toml
[issuer.aws_kms]
region               = "eu-west-1"
token_signing        = "direct"                                        # the default is "delegated"
token_key_arn        = "arn:aws:kms:eu-west-1:<account>:key/<key id>"  # P-256, signs tokens
audit_key_arn        = "arn:aws:kms:eu-west-1:<account>:key/<key id>"  # Ed25519, signs the audit chain
verify_key_arns      = []                                              # other keys to publish, not to sign with
expected_kids        = ["<kid>", "<kid>"]
secret_material_path = "/etc/attenuo/issuer-secret"
max_signatures_per_second = 200
credentials          = "web_identity"                                  # with its keys, as in ADR-0041
```

- Two keys, both required. The start check refuses a token key that is not `ECC_NIST_P256` for signing, and an audit key that is not Ed25519.
- **The type of a key in KMS decides where it is published**, with either value of `token_signing`. Of the ARNs in this section, P-256 keys go into the JWKS for tokens and nowhere else, and Ed25519 keys into the set of audit keys and nowhere else. That holds for `verify_key_arns` as well, which can list both. A key of any other type is refused. `expected_kids` has to name every one of them.
- **Public keys given as files** say by the setting what they are for. `[issuer] previous_key_paths` stays what it is: keys that signed tokens, which join the JWKS, and the audit set too when they are Ed25519. `previous_audit_key_paths` *(proposed, plan PR 4)* is for keys that verify the audit chain only, such as a retired audit key; they never join the JWKS. A retired Ed25519 KMS key belongs there also when it signed the audit chain and certified token keys, since it never signed a token. A key that is in use as an audit key (`audit_key_arn`) is refused in `previous_key_paths`.
- Delegated keys that were in use before the switch stay in the JWKS too, until their time is over (section 8).
- **No fallback.** When the key service does not answer, tokens fail with `signer_unavailable`. The server never makes a token key in memory instead.
- The limiter of the token class applies: `max_signatures_per_second` is required, and the audit chain keeps its part.
- `[issuer] private_key_pem_path` with a P-256 key is refused. A signing key in a file is Ed25519.
- **Tenants.** Direct signing with ES256 is refused with tenancy on, until a later step gives each tenant its own token key, its own secret file and its part of the rate limit. `[issuer.aws_kms]` itself is refused with tenancy on until its own tenant step (plan PR 9a).

### 7. What the SDKs accept

`verify_token` / `verifyToken` and the approval token check accept `EdDSA` and `ES256` by default, each only with a key of its own kind from the JWKS the caller passes. An option, `algorithms` *(proposed)*, narrows that to one.

Both are on by default because the choice of key is the issuer's, and the caller already trusts the issuer's JWKS. A default of Ed25519 only would add no safety: whoever can put a P-256 key into that JWKS can put an Ed25519 key there. It would only make each caller edit code on the day the issuer changes its key.

An SDK from before this step refuses ES256 tokens with "unsupported alg". So does any verifier that lists only `EdDSA`.

### 8. Moving to ES256

1. Upgrade everything that verifies: every attenuo server and proxy, a standby above all, since it would refuse the tokens in use after a takeover; the CLI; the SDKs; and other libraries whose list of algorithms must gain `ES256`. Nothing changes yet.
2. Publish the P-256 key without signing with it: its ARN in `verify_key_arns`, its `kid` in `expected_kids`, and a reload on every node. For a deployment that signs with a file or with Vault, `[issuer] previous_key_paths` takes the P-256 public key. It refuses one today; 13b changes that. **The new audit key goes ahead in the same way**, on every node: its ARN in `verify_key_arns`, or its public key in `previous_audit_key_paths`. Otherwise a node that takes over before its own switch does not know the key of the newest checkpoints. Wait until every verifier has read the JWKS again.
3. Switch `token_signing` on every node, a standby first. A standby that still says `delegated` would make a token key in memory after a takeover. New tokens are ES256. Tokens signed with the old key verify, and can be exchanged, until they expire. Delegated keys that were listed stay in the JWKS until their `not_after` plus the longest token lifetime, whatever `token_signing` says by then. The promise that no token key exists outside the key service begins when the last of them, or the old file key, has left the JWKS.
4. Take the old key out of the JWKS once the longest token lifetime has passed. Its public key must stay trusted for the audit chain as long as the log holds a checkpoint it signed. Today both use one list of keys, so this needs the separate set of audit keys of KMS plan PR 4: the old public key moves from `previous_key_paths` to `previous_audit_key_paths`.

**Changing the P-256 key** follows the same steps: publish the new one, wait, swap `token_key_arn` on every node, and keep the old one listed until the last token it signed has expired.

**Going back to a file key or to Vault** is the same in the other direction: publish the Ed25519 key, wait, switch, and remove the P-256 key later. The AWS audit key's public key goes into `previous_audit_key_paths` on every node before the switch, and stays there as long as the log needs it. **Going back to delegated keys** has no key that an operator could publish first, because the server makes it. So the operator sets `token_signing = "delegated"`, sets `key_arn`, the Ed25519 key that certifies token keys, and leaves `token_key_arn` in place. A node with both signs with the P-256 key until its own delegated key has been certified and listed for `jwks_publish_ahead_seconds`, and with that one afterwards. A restart or a takeover in between follows the same rule, since the list is in the store. Once the last token of the P-256 key has expired, `token_key_arn` is taken out.

### 9. Azure, and Google's HSM

Their HSM keys cannot sign Ed25519, so there **the audit chain needs ES256 as well**. That is more than tokens: checkpoints and prune anchors, `attenuo audit verify`, the export checks of both SDKs, their shared test files, and a version that stops an older attenuo from reading such a log ([ADR-0037](0037-postgres-and-high-availability.md)). Section 1 applies unchanged: the `kid` in a checkpoint names the key, and the key fixes the algorithm.

It is a step of its own, after tokens. With it both modes work there: delegated keys that an ES256 key certifies, or direct signing. Azure also needs a backend, a login and a decision about them. This ADR does not make that decision.

Until then, HSM-protected Google keys can sign tokens directly only beside an Ed25519 audit key, which at Google is protected by software. The guide has to say so.

## Steps

These replace the single PR 13 of the [plan](../design/kms-signer-plan.md). Each has an independent security review.

| Step | What | Who sees a change |
| --- | --- | --- |
| 13a | The key type with its algorithm in `attenuo-token`, the JWKS reader, `ou_sig`, and both SDKs verify ES256. Shared test files with good and bad tokens. | Verifiers accept ES256. No server issues it. |
| 13b | External signers for P-256 keys: the trait, the DER reader, low `S`, publication in the JWKS, P-256 public keys in `previous_key_paths`. Tested with an in-memory P-256 signer. | Nobody |
| 13c | `token_signing = "direct"` on AWS KMS, after PR 4 (the set of audit keys), PR 6 (the AWS backend) and PR 11 (approval tokens signed once). The guide, the threat model, the live script | Operators on AWS |
| 13d | ES256 keys in Google Cloud KMS (after PR 8) and through PKCS#11 (after PR 10), each when its backend is there | Operators there |
| 13e | The audit chain with ES256 | Operators of Azure and Google HSM keys, later |

13a is released before 13c, so that verifiers can be upgraded first.

## Consequences

- Good, because an organisation can have every token signed inside a KMS or HSM. AWS logs each signature: two for a root token, one for an exchange, one for an approval. Whether Google logs them by default is not verified (ADR-0041 section 10).
- Good, because a later algorithm, a post-quantum one above all, needs a new kind of key and no new rule.
- Good, because the content of a token is not sent to the key service.
- Bad, because each token waits for the key service: its latency, its quota, its price (about $3,900 a month on AWS at 100 exchanges per second; a root token costs twice an exchange), and no new tokens while it is down.
- Bad, because every verifier must be upgraded first, also those that are not attenuo's.
- Bad, because two algorithms are more code to check than one, in Rust, Python and TypeScript.
- Bad, because the Rust API changes: public keys are no longer always 32 bytes (`ExternalSigner::public_key`, `Issuer::public_key_id`).
- Neutral, because the covering rule and its [Lean proof](../design/lean-proof.md) say nothing about signatures.

### What it does not protect against

- **A server that is taken over.** While the attacker is inside, the key service signs what the server asks, and that can be a token that is valid for years. Cloud credentials copied from the host also sign from elsewhere until they expire, unless the key policy limits where they may be used. attenuo's own proxies refuse a token whose lease is not in the store, but an attacker inside the server can also write the lease. A verifier that checks only the JWKS accepts such a token for as long as the P-256 key is in the JWKS, and that key does not change by itself. **So after a takeover the token key has to be replaced and taken out of the JWKS, and the leases made in that time have to be revoked.** Delegated keys need the same care: each one leaves the JWKS soon after its hour, but an attacker inside can have keys of their own certified. What direct signing gives is that the key cannot be copied, and on AWS that each signature is in a log the attacker does not control.
- **A signer with bad randomness.** ECDSA gives its private key away when two messages are signed with the same nonce. That is up to the key service. attenuo makes no ECDSA signature for its tokens itself.

### Confirmation

Tests every step has to pass, beside its own:

- An ES256 token whose header says `EdDSA`, and the reverse, is refused in Rust and both SDKs. So are `none`, `HS256` with the public key as the secret, and `ES384`.
- A token whose `kid` names a key of the other algorithm is refused.
- A high-`S` signature, a DER signature inside a token, and signatures of 63 and 65 bytes are refused.
- A token with an Ed25519 `ou_sig` under an ES256 signature, and the reverse, verifies in Rust.
- A server with an Ed25519 key issues byte for byte what it issued before, and the existing test files do not change.
- A signature with padding, a stray character, or unused bits in its last character is refused by all three.
- A token signed with an audit key is refused, whether that key came from `audit_key_arn`, `verify_key_arns` or `previous_audit_key_paths`.
- After a switch in either direction no token is signed with a key that was not listed for `jwks_publish_ahead_seconds`, and every key stays listed until the last token it signed has expired.
- A mixed JWKS, in either order, verifies tokens of both kinds, with and without a `kid`.
- Each check is taken out once by hand, and a named test fails.

## Facts not verified

| Fact | What it changes |
| --- | --- |
| The form of an EC signature from Google Cloud KMS (we expect DER) and from Azure (we expect `R` and `S`) | Which conversion the backend does |
| The latency of `Sign` with a P-256 key | What the guide says about speed |
| That CloudHSM signs P-256 in FIPS mode | The strict route in FIPS mode through PKCS#11 |
| The size of the smallest ML-DSA signature (from memory), and whether its JOSE algorithms are registered yet | When option D is taken up |
| Which JOSE libraries refuse a high `S` | Nothing in attenuo, since it issues the low one |

## Open questions for the owner

All four are answered, each as recommended: see [More Information](#answers-of-2026-12-23).

1. **Both algorithms by default in the SDKs?** Recommendation: yes (section 7).
2. **Refuse a high `S`?** It is stricter than the RFC. Recommendation: yes, since only attenuo issues these tokens.
3. **ES384 at the same time**, because Google names P-384 as the minimum for now? Recommendation: no. Add it when a customer's rules ask for it; the way is open.
4. **P-256 keys in a file**, for organisations that must use NIST curves but have no KMS? Recommendation: not in these steps. It is a small addition later.

## More Information

[ADR-0035](0035-external-signer.md) (the external signer), [ADR-0041](0041-cloud-kms-and-hsm-signers.md) (cloud KMS and HSM signers, and why delegated keys are the default), the [KMS plan](../design/kms-signer-plan.md).

### Answers of 2026-12-23

The owner answered the four open questions, each with its recommendation. The rules above were written with these answers in mind and do not change. The status stayed `proposed` that day.

1. **The SDKs accept both algorithms by default** (section 7).
2. **A signature with a high `S` is refused.** That is stricter than the RFC. It costs nothing, since only attenuo issues these tokens and it always writes the low one.
3. **No ES384 for now.** It is added when a customer's rules ask for it.
4. **No P-256 keys in a file in these steps.** They can come later as a small addition.

### Accepted on 2026-12-24

The owner accepted this ADR with the four answers above. Step 13a was built by then, and nothing after it.

ES256 is one more choice, not a move away from Ed25519: a deployment that changes nothing keeps signing with Ed25519. The owner also wants post-quantum signatures offered beside the two. They get an ADR of their own (option D).

What was known about P-256 that day:

- **Neither ES256 nor Ed25519 is safe against a large quantum computer.** ES256 is no step towards that.
- On 5 December 2026 Anthropic and OpenAI [said](https://www.anthropic.com/news/joint-statement-cryptography) that they had found weaknesses in some of the cryptography in wide use. They did not name it, said that the NIST post-quantum standards are not affected, saw no immediate threat to the public, and supported a faster move to post-quantum cryptography.
- Chrome [intends to stop trusting](https://blog.google/security/keeping-https-connections-safe-in-chrome/) public certificate authorities with a P-256 key on 15 March 2027, and advises website operators to move their own keys away from P-256. That is about TLS certificates, not about tokens.

So, once a server can sign with ES256, choose it only where a rule asks for a token key that never leaves the key service.

### Step 13a as built, 2026-12-23

The verifiers are built; no server signs with a P-256 key, and a server or proxy cannot be given one to trust before 13b. `algorithms` in section 7 exists under that name. The rules above left these points open:

1. **A key of a JWKS is trusted under the `kid` listed with it.** The reader does not compute the `kid` from the key and compare. Whoever writes the JWKS chooses the keys, so a comparison would add no safety, and other issuers and tests list names of their own.
2. **When two usable keys have one `kid`, the first is the one it names.** No other is tried. A key that cannot be used does not take the name from a usable one after it.
3. **`use` is read as `alg` is.** Both may be left out. A `use` other than `sig` makes the key unusable.
4. **Every part of a token has one spelling**, not only the signature: the SDKs refuse padding, other characters and unused bits in the header and the payload as well, as the Rust verifier already did.
5. **A null `kid` in the header is no `kid`**, in all three languages. A `kid` that is not a string is refused.
6. **A weak Ed25519 key in a JWKS is unusable in the SDKs too**, as it was in Rust and in the SDKs' checks of the audit log.

### Step 13b as built, 2026-12-25

An issuer in the library can sign tokens with a P-256 key that an external signer holds. No server can: no section of the config names such a signing key. `[issuer] previous_key_paths` takes a P-256 public key. The rules above left these points open:

1. **The backend says which form its answer has**, DER or 64 bytes. Nothing is guessed from the bytes. The conversion is in one place in `attenuo-token` and not in each backend, as section 3 had it.
2. **The issuer refuses at its first use, not when it is made.** The audit key is given in a call of its own, so an issuer with a P-256 key and no audit key can exist for a moment. It signs nothing, passes no self-test, and a server does not start with it.
3. **A P-256 key never counts as deterministic**, also when its signer says so (RFC 6979). There is one rule for all of them, and a key service may change how it signs. So the secret of section 5 never comes from such a key.
4. **A P-256 key in the list for the audit log is an error**, not a key that is left out. The operator would otherwise believe that the log is covered.
5. **In `previous_key_paths` only the public half of a P-256 key is taken.** For an Ed25519 key either half is, because the old signing key was a file. No P-256 key of attenuo was ever in one.
6. **With tenancy on, no list takes a P-256 key**, `previous_key_paths` included. Section 6 refuses direct signing there, and none of the rules between tenants were looked at with such keys. A later step can open it.
7. **Every node has to run a version with this step** before the key is listed: 0.6.0 and older refuse to start or to reload with it. In section 8 that is the order of points 1 and 2 already.
8. **A reader that does not know `kty` `EC` has to skip the key** (RFC 7517 section 5). The JWKS holds one only after the operator lists it.
