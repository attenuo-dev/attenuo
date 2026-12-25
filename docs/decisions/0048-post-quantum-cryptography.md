---
status: accepted (amended 2026-12-25, see [More Information](#more-information))
date: 2026-12-24
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0048. Post-quantum cryptography: hybrid key exchange in TLS first, ML-DSA as a further signature algorithm for the audit chain and for tokens, and every algorithm chosen by the operator's keys

## Context and Problem Statement

attenuo signs with Ed25519 and talks over TLS with X25519 or a NIST curve. A large quantum computer would break all of these. Nobody is known to have one.

The question became more pressing in December 2026, for a reason that has nothing to do with quantum computers. Anthropic and OpenAI [said together](https://www.anthropic.com/news/joint-statement-cryptography) on 5 December that they had found weaknesses "in some of the cryptography that protects the internet". The statement names no algorithm. It says that NIST's post-quantum standards are not affected and that there is no immediate threat to the public. [NIST](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) said on 3 December that organisations should accelerate their move to post-quantum cryptography, and that it "will soon release a revised and more aggressive deprecation timeline". It gives no dates yet. [Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) "intends to stop trusting" keys of certificate authorities that use ECDSA P-256 on 15 March 2027, for certificates that chain to a root in the Chrome Root Store. Private authorities are not part of that change.

attenuo is self-hosted software, and its users follow different rules: some need Ed25519, some a NIST curve inside a key service, some post-quantum algorithms by a date. How does attenuo offer all of them, and in what order is the post-quantum part built?

Only step Q1 is built, for the parts [More Information](#more-information) names. Names marked *(proposed)* do not exist today.

## Decision Drivers

- Protect first what an attacker can record or keep today and break later.
- An operator who changes nothing keeps working, and so do their verifiers.
- Published standards and maintained libraries only. No cryptography of our own.
- The rule of [ADR-0047](0047-tokens-signed-with-es256.md) section 1: the key fixes the algorithm, never the token.
- It must be possible to say which algorithms a deployment relies on, and to refuse the older ones.

## Where attenuo uses cryptography

Read from the code of `main` on 2026-12-24. Verifiers there also accept ES256 tokens (ADR-0047), though no server signs with it yet.

### What a quantum computer would break

| Use | Algorithm today | What an attacker who breaks it gets | When it matters |
| --- | --- | --- | --- |
| **Key exchange of every TLS connection**: the listeners, and the connections to Vault, Google Cloud KMS, identity providers, brokers, upstreams, SIEMs, S3 and Postgres | X25519, P-256 or P-384 (`rustls` with `ring`) | The recorded traffic: tool arguments and results, client secrets, upstream credentials, data keys that Vault unwraps | **Traffic recorded today can be read later** |
| **Audit checkpoints and prune anchors**, and on Postgres the signed delivery rows, key ceilings and records of the digests in force | Ed25519 | A rewritten log with valid signatures | **As long as the log is kept as evidence**, often years |
| Tokens, `ou_sig`, approval tokens, statements for a token broker, certificates of delegated keys | Ed25519 (ES256 with ADR-0047) | Tokens of their choice, until the key leaves the JWKS | From the day the key can be broken while it is trusted. An old token is worth nothing |
| DPoP proofs | Ed25519 or P-256, the client's key | Use of a stolen token that is bound to that key | While the token lives |
| Client assertions (`private_key_jwt`) | RS256, ES256, EdDSA, the client's key | A sign-in as that client | While the key is registered |
| ID tokens, ID-JAGs, WAGs, actor tokens | RS256, ES256, EdDSA, the identity provider's key | A sign-in as any user of that provider | While the provider's key is trusted |
| TLS certificates: the server's, clients' (`tls_client_auth`, `x5c`, SPIFFE), and the public roots built in | RSA, ECDSA, Ed25519 | To pose as the server or a client during a connection | While the certificate is valid |
| The key held by Vault, Google Cloud KMS or an HSM (PKCS#11) | Ed25519 | As for tokens and checkpoints | As for those |
| Release images (cosign, keyless) and the npm provenance | Sigstore's algorithms | A false image or package that looks signed | While the release is in use |

### What stays safe

| Use | Algorithm | Why |
| --- | --- | --- |
| Sealed audit records and stored values ([ADR-0040](0040-customer-held-encryption-keys.md)) | AES-256-GCM, HKDF-SHA256, HMAC-SHA256 | A quantum computer only speeds up a search for the key, and 256 bits leave enough |
| The wrapping of data keys: a local file, or a Vault Transit key of type `aes256-gcm96` | AES-256-GCM | The same. But the data key travels over TLS, so the first row above applies to it |
| The audit hash chain, thumbprints, argument digests | SHA-256 | The same |
| `kid`s | The first 16 bytes of a SHA-256 | A `kid` only picks a key from a list that is trusted already. To pin a key, use the full hash (section 3) |
| DPoP nonces, webhook signatures, AWS request signing, keyed digests | HMAC-SHA256 | The same |
| Session ids, bearer secrets | Random values | There is nothing to compute them from |

So stored data needs no new encryption, and no hash changes. What changes is key exchange and signatures.

## What is available today

**Standards.** ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) are final. [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/) (May 2026) registers `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` for JOSE, with the key type `AKP`. This settles the open point of ADR-0047, option D. FN-DSA, whose signatures are smaller, is not a final standard. Signatures that combine ML-DSA with an elliptic curve are [a working group draft](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/) and not registered.

**Sizes and speed**, measured on 2026-12-24 with `aws-lc-rs` 1.20.0 and `ring` 0.17.14, one thread of a shared 4-core cloud machine, a message of 4,923 bytes, median of 3,000:

| Algorithm | Public key | Signature | In base64url | Sign | Verify |
| --- | --- | --- | --- | --- | --- |
| Ed25519 (`ring`, as today) | 32 | 64 | 86 | 57 µs | 100 µs |
| ML-DSA-44 | 1,312 | 2,420 | 3,227 | 146 µs | 75 µs |
| ML-DSA-65 | 1,952 | 3,309 | 4,412 | 244 µs | 113 µs |
| ML-DSA-87 | 2,592 | 4,627 | 6,170 | 279 µs | 142 µs |

Speed is no obstacle. Size is.

**Libraries.** Signatures made with `aws-lc-rs` verified in Python (`cryptography` 51.0.1) and in Node.js 24.24.0, for all three parameter sets.

| Part | Post-quantum support |
| --- | --- |
| Rust: `ring` | None |
| Rust: `aws-lc-rs` 1.20.0 | ML-KEM and ML-DSA. The API is close to `ring`'s |
| Rust: `rustls` 0.23.49 | With `aws-lc-rs`: `X25519MLKEM768`, offered first, and ML-DSA certificates. Its `ring` provider is [deprecated](https://github.com/rustls/rustls/pull/3487) since 0.23.48 because it has neither |
| Python SDK | ML-DSA from `cryptography` 48 in its wheels. The SDK's extras ask for 41 today |
| TypeScript SDK | ML-DSA from Node.js 24.7. Node.js 22.24.0 does not have it. The SDK supports 20 and up |

**Key services.**

| Service | ML-DSA | Notes |
| --- | --- | --- |
| [AWS KMS](https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html) | 44, 65, 87, in its FIPS 140-3 level 3 HSMs | A message up to 4 KB, or `EXTERNAL_MU`: a 64-byte value the caller computes from a message of any size. The result is an ordinary ML-DSA signature |
| [Google Cloud KMS](https://docs.cloud.google.com/kms/docs/algorithms) | 44, 65, 87, software keys only | Up to 64 KiB, or an external mu |
| [Azure Managed HSM](https://learn.microsoft.com/en-us/azure/key-vault/managed-hsm/about-keys-details) | Not listed (page of May 2026) | P-256 and P-384 are |
| [Vault Transit](https://developer.hashicorp.com/vault/docs/secrets/transit) | Enterprise only | |
| [OpenBao Transit](https://openbao.org/docs/secrets/transit/) 2.7 | `mldsa-44`, `-65`, `-87` | Open source |
| [AWS CloudHSM](https://docs.aws.amazon.com/cloudhsm/latest/userguide/pkcs11-mechanisms.html) | Through mechanisms of its own | Other HSMs: `CKM_ML_DSA` of PKCS#11 3.2, which the `cryptoki` crate 0.12.1 has types for |

`EXTERNAL_MU` matters beyond this ADR. ADR-0047 exists because AWS signs at most 4,096 bytes with Ed25519 and tokens are larger. ML-DSA on AWS has no such limit in practice.

### What it does to a token

Tokens travel in the `Authorization` header. This is the length of a whole token in characters, computed from the [recorded signing-input sizes](https://github.com/attenuo-dev/attenuo/blob/main/crates/attenuo-token/tests/fixtures/signing-input-sizes.txt), good to a few bytes. "Constrained" is as in [ADR-0041](0041-cloud-kms-and-hsm-signers.md) section 2.

| Token | Ed25519, today | ML-DSA-44, both signatures | ML-DSA-44, section 4 below | ML-DSA-65, section 4 | ML-DSA-87, section 4 |
| --- | --- | --- | --- | --- | --- |
| Depth 1, 1 plain capability | 1,415 | 8,750 | 4,505 | 5,690 | 7,448 |
| Depth 2, 10 plain | 2,791 | 10,126 | 5,881 | 7,066 | 8,824 |
| Depth 2, 10 constrained | 5,010 | 12,345 | 8,100 | 9,285 | 11,043 |
| Depth 3, 10 constrained | 6,979 | 14,314 | 10,069 | 11,254 | 13,012 |
| Depth 3, 20 constrained | 12,035 | 19,370 | 15,125 | 16,310 | 18,068 |

[nginx](https://nginx.org/en/docs/http/ngx_http_core_module.html#large_client_header_buffers) refuses a header field over 8 KB by default, and the limit can be raised. An [AWS Application Load Balancer](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-limits.html) refuses one over 16 K, and that cannot be changed. attenuo's own server has no lower limit of its own; `attenuo connect` takes a token of up to 16 KiB.

A token carries two signatures: its own, and `ou_sig` over the user and the first hop. `ou_sig` sits inside the claims, so it is base64url-encoded twice. With ML-DSA-44 it alone would cost about 4,200 characters, more than the outer signature.

## Considered Options

- A. Post-quantum in stages: TLS, then the audit chain, then tokens and the rest, each algorithm beside the present ones.
- B. Change everything to ML-DSA at once and make it the default.
- C. Wait for smaller signatures (FN-DSA) and for combined ones.
- D. Move from P-256 and Ed25519 to P-384 only.

B breaks every verifier in use and makes small tokens several times larger, for a threat that for tokens is not here yet. C leaves recorded traffic and long-lived logs open for years, though what protects them exists now. D is allowed by today's rules and helps if 256-bit curves turn out weak, but a quantum computer breaks P-384 too. It is worth having as one more choice (section 1), not as the answer.

## Decision Outcome

Chosen option: A.

### 1. The operator's key chooses the algorithm

The table of ADR-0047 section 1 grows. Every rule there holds for each row: the key fixes the algorithm, the header's `alg` can only make a token fail, and no key is read from the token.

| Key | `alg` | JWK | State |
| --- | --- | --- | --- |
| Ed25519 | `EdDSA` | `OKP`, `Ed25519` | The default, as today |
| P-256 | `ES256` | `EC`, `P-256` | ADR-0047 (accepted), opt-in. The verifiers are built, signing is not |
| P-384 | `ES384` | `EC`, `P-384` | This ADR, opt-in, in a key service |
| ML-DSA | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | `AKP`, with `alg` and `pub` | This ADR, opt-in, in a file or a key service |

- An `AKP` key without `alg`, or with a `pub` of another length than its `alg` has, is unusable. So is a public key that carries `priv`, wherever attenuo reads one: a JWK Set, a client's keys, a DPoP proof.
- The thumbprint of an `AKP` key (`cnf.jkt` for DPoP) covers `alg`, `kty` and `pub`, as RFC 9964 section 6 says.
- `kid` is made as for the others, over the SubjectPublicKeyInfo of [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881).
- ML-DSA is used in its pure form with an empty context, as RFC 9964 says. The pre-hashed variant is not accepted. For AWS and Google attenuo computes the external mu, which gives the same kind of signature.
- A private ML-DSA key in a file is its 32-byte seed in PKCS#8. The other two forms of RFC 9881, the expanded key and both together, are refused.
- **Tenants.** ML-DSA and ES384 issuer keys, the second audit key and the secret file of section 4 are refused with tenancy on, until a step of their own gives each tenant its own. ADR-0047 does the same for ES256.
- ES384 gets the rules ADR-0047 has for ES256: a fixed-length signature, low `S`, a strict reader for DER. The digest is SHA-384. The owner's answer there was no ES384 until a customer's rules ask for it. This ADR proposes to add it now, for two reasons. Chrome's step shows that P-256 keys which must last are being retired, though it is about public certificate authorities and not about tokens. And the key services offer P-384 where they offer nothing better: [Google](https://docs.cloud.google.com/kms/docs/algorithms) does not recommend P-256 or Ed25519 and names P-384 as the stopgap where a post-quantum algorithm is not possible, and the page of Azure's Managed HSM lists P-384 but no ML-DSA.
- RSA is not added for attenuo's own tokens. ES384 serves the same rules with a signature a quarter the size.

**The guide recommends** Ed25519 for most deployments today, ML-DSA-44 for tokens that must be post-quantum (the smallest), and ML-DSA-87 for the audit chain, where size does not matter and the signature has to last. It says that ES256 and ES384 are for rules that ask for a NIST curve, and that neither is post-quantum.

**The strength of a verifier is that of the weakest key it trusts.** While an Ed25519 key is in the JWKS beside an ML-DSA one, whoever breaks the Ed25519 key can still sign tokens. A move to ML-DSA protects from the day the last older key has left the JWKS. The guide and the report of section 7 say so.

### 2. TLS: hybrid key exchange, first and on by default

- `rustls` is built with `aws-lc-rs` in place of `ring`, on every connection attenuo makes or accepts: the listeners, the HTTP clients of server, proxy and CLI, and Postgres.
- `X25519MLKEM768` is offered and preferred. It combines X25519 with ML-KEM-768, and the connection stays safe while either holds. A peer that does not know it gets P-384, X25519 or P-256 as today. So no deployment has to change anything.
- `key_exchange` in `[server.tls]`, `[admin_ui.tls]` and `[admin_ui.scim.tls]`, and *(proposed)* for outgoing connections, is `"prefer_post_quantum"`, the default, or `"require_post_quantum"`, which refuses the older groups.
- The group of each connection goes into a metric, so an operator can see who still uses the old ones before requiring the new.

This was tried on 2026-12-24 with a throwaway build of `main`, the listeners and Postgres connections switched to `aws-lc-rs` and the HTTP clients left on `ring`. Node.js 24.24.0 connected to that server with `X25519MLKEM768` without any setting, and a client that offers only X25519 still connected. The 134 unit tests and 141 integration tests of `attenuo-server` about TLS and certificates passed. The rest of the suite, the Postgres tests among them, was not run.

In a separate test, a TLS 1.3 handshake with the hybrid group sent 1,591 bytes from client to server and 1,935 back, with a P-256 certificate. Python clients follow the OpenSSL they are linked with.

This comes first because recorded traffic cannot be protected afterwards, and because it needs nobody's cooperation.

**Certificates** come after. With `aws-lc-rs`, `rustls` accepts ML-DSA certificates and keys, so an organisation with a CA of its own can use them for the server and for `tls_client_auth`. The same handshake with an ML-DSA-65 certificate sent 10,298 bytes back. Public CAs do not issue them. For the web, Chrome plans a different form, Merkle Tree Certificates. An attacker must break a certificate's key while the certificate is valid, so this is less urgent than key exchange.

### 3. The audit chain: a second signature

The chain is signed by a pair of keys: an Ed25519 key as today (or ES256, where step 13e of ADR-0047 allows it), and an ML-DSA key. "Ed25519" below stands for the first of the two. Everything the audit signer signs carries both signatures over the same message: checkpoints, prune anchors, and on Postgres the delivery rows, key ceilings and records of the digests in force. The message starts with attenuo's own framing, which names what is signed. For the second signature that name is another one. (The context parameter of ML-DSA itself stays empty, as in section 1.)

These signatures are few, so their size costs little. The log stays sound if either algorithm falls.

**The keys.**

- `[issuer] audit_cosign_key_path` *(proposed)*, or a key of the key service, is the ML-DSA key. `[issuer] audit_key_path` *(proposed)* is an Ed25519 key for the chain alone. Without it the issuer's Ed25519 key signs the chain, as today. It is required when the issuer's key is of another type, so a move of the tokens to ML-DSA never leaves the chain without its Ed25519 signature. It is a new key: one that signs or signed tokens is refused there, because audit keys are not in the JWKS and the tokens in use would stop verifying.
- **Audit keys are published in the set of audit keys and not in the JWKS for tokens**, as [ADR-0041](0041-cloud-kms-and-hsm-signers.md) and ADR-0047 decided: anyone who has a key of the JWKS can make tokens. So a token signed with either audit key is refused, and an ML-DSA token key never counts for the chain. The one exception is today's case, an Ed25519 key that signs both. When tokens have moved to ML-DSA and the last token of that key has expired, it goes from the JWKS to `previous_audit_key_paths`. Otherwise it could make tokens for as long as the log is kept. That set and that setting come with [plan](../design/kms-signer-plan.md) PR 4, so this waits for it.
- Retired keys of both types go into `previous_audit_key_paths`. A new key of either type goes there first, on every node, and its hash to those who verify off the host. Then the keys are changed.
- An ML-DSA key that only certifies token keys (section 4) is published as what it is and is not taken for the chain's second key.
- An operator can keep the ML-DSA key in a key service and the Ed25519 key in a file, or the other way round.

**The rule for a verifier that is given an ML-DSA audit key.**

- A checkpoint or anchor counts when both signatures verify, each by a trusted key of its own type.
- One with only a valid Ed25519 signature is *not covered*, like entries after the last checkpoint. So is one whose second signature names an ML-DSA key the verifier does not trust. Neither is an error by itself, but nothing rests on it.
- A checkpoint of that kind is covered after all when its number and hash are confirmed by something with both signatures: a later checkpoint whose chain of hashes contains them, or an anchor that names them. Its time is not confirmed. This is what makes a log from before the switch verify.
- An anchor of that kind is covered only when the covered part of the chain holds the prune record it names, and that record matches it. The hash at the boundary is not enough: with a broken Ed25519 key someone could cut the start off a log and claim that it was pruned. A sealed prune record counts only for a reader that opens it and compares what it says: to any other reader it is some sealed admin record. Without a record that counts, an anchor needs both signatures.
- One with a signature that does not verify under the trusted key it names is invalid, whichever of the two it is. An unknown Ed25519 key is an error, as today.

**The switch** is a command of its own *(proposed)*. It works on the store while no server signs: it takes the leader's place on Postgres, and the server is stopped on SQLite. It verifies the log with the keys it had, signs the head with both keys, and adds the second signature to every anchor in the store and to the signed rows of Postgres that are in force. It commits all of this or none of it.

- **The order.** Every node gets the new version and the public ML-DSA key in `previous_audit_key_paths`. The servers stop. Every node that can lead gets the ML-DSA signing key, since one with only the public key could not lead afterwards. The command runs, and the servers start. A log with no entries needs no command: the server signs its empty head with both keys before the first entry.
- **The config says what a server demands, never the store**, because whoever can write the store could take a marker out. The setting that counts is the ML-DSA signing key, at the start, at a reload of the keys and at a takeover. With it, a server refuses any checkpoint that is not covered by the rule above, and any anchor or row in force without both signatures, since the switch gave both to all of them. A public key in `previous_audit_key_paths` only lets a second signature be checked, and demands none of the server. Without the signing key, a server refuses to start or to lead on a log that holds second signatures.
- **When a server with the signing key finds a log without second signatures,** it refuses to start. Its message names both possible reasons: the switch was not made, or the second signatures were removed. It does not simply tell the operator to run the command.
- **It runs once.** It refuses a store that holds a second signature already. An attacker with a broken Ed25519 key could remove those and rewrite the log, and a second run would then sign the forgery. So the command wants the copies shipped off the host, or the operator's explicit word that there are none. It compares their hashes with the log, and refuses when one differs or has a second signature. At the end, where a sink is set, it ships the head again with both signatures, so that such a copy exists from the first day. If it stops between the commit and this, the next start ships it.
- **After it nothing is written with one signature.** When either signer is down, checkpoints stop, and with them the tool calls once the log reaches its limit without one, as today with a single signer.
- **There is no way back** to one signature for a log that was switched. The keys can be changed, but a log that needs two today must not pass with one tomorrow. If someone needs a way back, it gets a decision of its own.

What this gives:

- **The past is covered at once.** A checkpoint signs the hash of the head, and the chain of SHA-256 hashes ties every earlier entry to it. The first checkpoint with both signatures therefore covers the whole log up to it, as the log stood that day. No entry is signed again. This is the reason to switch early: it cannot vouch for what was changed before.
- **Archives from before the switch** have one signature, in their checkpoints and in the anchor of their header. They are covered when they are given together with the files after them, up to one with both, since each file starts with the hash the one before it ends with. An anchor whose prune record is sealed also needs a reader that can open it. Alone, an old archive is reported as signed with Ed25519 only.
- **A prune after the switch at an older boundary** first adds the second signature to the checkpoint there, once the server has confirmed it by a later one. So the archive verifies alone, as `attenuo audit prune` demands before it deletes anything. The second signature is made under a name of its own here, which vouches for the number and the hash and not for the time.
- **Between listing the public key and the switch,** a verifier that takes the published set has an ML-DSA key and a log without its signatures. It reports the log as not covered, and `attenuo audit prune` refuses. The guide says so, and that the time between the two should be short. An archive made before the switch and not yet used for its prune is made again.
- **Copies shipped off the host** carry both signatures. The second one lies outside the object whose hash the copy records, so older readers still find that hash right. A copy with one signature matches a checkpoint that has got its second since. A copy with two and a checkpoint with one is a mismatch: the second signature was removed.

**How a verifier knows to expect the second signature.** Whoever can change the set of audit keys that a verifier fetches can leave the ML-DSA key out, and the log then looks like one that never had a second signature. Or they can put a key of their own in its place. The set alone proves nothing against them. The answer lies with the verifier, in `attenuo audit verify` and in both SDKs' export checks:

- `--require ML-DSA-87` *(proposed)* fails when no such key is given or the log is not covered by one, and so finds a key that was left out.
- `--audit-key-sha256 <hash>` *(proposed)* names a key by the full SHA-256 of its SubjectPublicKeyInfo, and finds one that was replaced as well. It implies `--require`. It can be given more than once, for a log signed under several keys, and then no other ML-DSA key counts. The hash is computed from the key, never read from the set.
- A set that was saved off the host when the key was made does the same as the hash.
- When the keys came from the server and none was named by its hash, the command says so, with `--require` too. The guide tells operators to keep the hash or the saved set where the server's administrators cannot change it.

How the second signature is stored, exported and versioned (a schema step, and whether older readers must refuse) is settled in the step itself, with the rules of [ADR-0037](0037-postgres-and-high-availability.md) for older versions.

### 4. Tokens: one ML-DSA signature, and a keyed digest for `ou_sig`

An issuer whose key is ML-DSA signs tokens, approval tokens and broker statements with it. For `ou_sig` there are two ways:

- **Keep it a signature.** Nothing new to design, and about 4,200 more characters in each token. Even the smallest token would be over nginx's 8 KB.
- **Make it an HMAC-SHA256** *(chosen)*, 43 characters, under a key derived from a secret of the server.

`ou_sig` guards against a fault of attenuo itself: an exchange that changed the user or the first hop would be caught, though the outer signature is fine. A keyed digest does the same job wherever the secret is.

- This is `ou_sig_v` 4, over the same message as version 3 but under a context of its own. It is used only with an ML-DSA issuer key. Version 3 stays for the other keys, byte for byte.
- **The key** is derived with HKDF-SHA256 from the file `secret_material_path`, with a label of its own and the issuer's name, so that it differs from the keys for DPoP nonces and subject digests and between issuers. ADR-0041 and ADR-0047 introduce that file for keys whose signatures differ each time. With an ML-DSA issuer key it is always required, whatever the key service says about its signatures. For a key in a file the setting is `[issuer] secret_material_path` *(proposed)*. It is the same on every node, and the values of `ou_kid` below join the digest that nodes compare, so a node with another file is found before it leads.
- **`ou_kid`** names the secret by a value derived with another label, which tells nothing of the key.
- **The version must fit the key.** Version 4 is accepted only when `ou_kid` names a secret, and version 3 only when it names an Ed25519, P-256 or P-384 key that is still trusted. Version 3 under an ML-DSA key is refused. `ou_sig` is copied through every exchange, so for a while after a change of the issuer key there are tokens with version 3 inside and an ML-DSA signature outside, or the reverse. Both are valid as long as the key or secret of each is trusted.
- **The order of a change.** The file may be set beside an issuer key of any type; today it is refused beside a key that does not need it. Beside an Ed25519 key it is used only to check version 4, and DPoP nonces and subject digests stay as they are. They change when the issuer key becomes ML-DSA, and again with the file, as ADR-0047 section 5 describes: nonces are asked for again, and a subject has another digest in the log from then on. So: put the file on every node, a standby first, and only then switch the issuer key. A node without it would refuse the tokens in use after a takeover. When going back to another key, the file stays until the last token with version 4 has expired.
- **To change the file**, `previous_secret_material_paths` *(proposed)* lists secrets that are only checked against. The new file goes there on every node first, then the two change places, and the old one is taken out when the last token under it has expired.

Who can check version 4:

| Part | Holds the secret | What it does with `ou_sig` |
| --- | --- | --- |
| The server, every node, with the proxy that runs inside it | Yes | Checks it. A digest that is wrong, or an `ou_kid` it does not know, refuses the token |
| A proxy that runs as a process of its own (there is none today) | No | Reports the check as not made |
| The CLI (`token inspect --verify`) | No | Prints "not checked" |
| Both SDKs | No | Do not check `ou_sig` of any version, and say so, as today |
| Any other verifier with only the JWKS, the Rust library included | No | The result says that the check was not made. The caller has to ask for that result, so it cannot be mistaken for a check that passed |

No part treats a check it did not make as made. The outer signature covers the same claims, and all of them check that. The secret is not given to more parts to change this: whoever holds it can make an `ou_sig` for any user and first hop. They can never make the outer signature, so they cannot make a token.

- **What is gained.** The secret and the signing key are separate. Whoever has only the ML-DSA signing key cannot make a token for a user and first hop of their choice that attenuo's own server accepts. They can still copy the `ou_sig` of a real token and choose what it does not cover: the hops after the first, the lifetime, the binding to a holder's key. Approval tokens and broker statements have no `ou_sig`, so the signing key alone makes those. All of this is so today.
- **What is lost.** Someone who has only the JWKS cannot check `ou_sig`. [RFC-0001](../spec/rfc-0001-attenuo.md) says today that every verifier must check it. Step Q3 changes that.

Then:

- `attenuo connect` takes tokens of up to 32 KiB, the server's cache of verified tokens, which takes tokens of up to 16 KiB today, gets a limit on its total size so that it can take them too, and the guide has the settings for nginx and other proxies, with the table above.
- An issuer can keep tokens small in the usual ways: fewer capabilities for each agent, plain ones where a constraint adds nothing.
- **The brokers of [ADR-0046](0046-per-user-upstream-credentials.md)** verify statements that the issuer key signs. A broker that does not know ML-DSA refuses them, and per-user upstream tokens stop. Such a deployment keeps its Ed25519 issuer key until the broker is ready.
- **Delegated keys** (ADR-0041) can be ML-DSA in the same way: an ML-DSA key in the key service certifies an ML-DSA token key that lives for an hour. A delegated Ed25519 key that an ML-DSA key certifies is **not** post-quantum, since verifiers trust the token key itself. It only leaves an attacker little time. The reverse is not post-quantum either: whoever breaks the Ed25519 key that certifies an ML-DSA token key, and can write the store, can certify a key of their own.
- **Direct signing on AWS** works at every token size through `EXTERNAL_MU`, inside an HSM. For an organisation that allows no token key outside the key service, it is a post-quantum alternative to ES256.

### 5. Holder binding: certificates rather than larger proofs

A DPoP proof carries its public key and a signature in every request. With ML-DSA-44 that is about 6,000 characters each time, over today's limit of 4,096 and on top of the token.

- `ML-DSA-44` is accepted in proofs, opt-in, with a limit of 8,192 bytes for such a proof. ML-DSA-65 and 87 are not: they do not fit a header sensibly.
- The guide recommends certificate-bound tokens ([ADR-0022](0022-certificate-bound-tokens.md)) with an ML-DSA client certificate instead. The large keys then travel once for each connection, not once for each request. It needs a CA of the organisation's own, and Rust or OpenSSL 3.5 clients. It does not fit every delegation: a child token can only be bound to the certificate of its parent, so a sub-agent with a key of its own still needs DPoP, with ML-DSA-44 or with a key made for the run.
- A DPoP key can be made anew for every run, and a proof is only useful while the token lives. So this is not urgent.

### 6. What others sign

ID tokens, ID-JAGs, WAGs, actor tokens and client assertions are accepted with ML-DSA when the entry's list of algorithms names it. The lists keep their defaults. For client assertions this is useful now. For identity providers it depends on when they sign with it. attenuo cannot make a sign-in stronger than the provider's key.

Release signatures depend on Sigstore and npm. attenuo follows them. Each release also has a `SHA256SUMS` file, which helps only someone who gets it from a place they trust.

### 7. One place that says where a deployment stands

`attenuo crypto report` *(proposed)* reads a config and prints each use from the first table with the algorithm in force and whether it is post-quantum, as text and JSON. Agencies ask for such an inventory as the first step of a migration.

`[crypto] require_post_quantum = true` *(proposed)* refuses the start while anything attenuo controls is not: the key exchange, the keys in the JWKS, the key that certifies delegated keys, the second audit key (which implies the switch of section 3), the algorithms allowed for proofs and assertions. It names what is missing. What others control (an identity provider's keys, a public CA) is listed as a warning and does not stop the start.

## Steps

Each is its own pull request or a few. A change to the token format or the audit schema also needs what [the RFC process](../spec/README.md) asks for.

| Step | What | Waits for | Who sees a change |
| --- | --- | --- | --- |
| Q1 | TLS with `aws-lc-rs`, hybrid key exchange preferred, the metric, `key_exchange` | Nothing | Everyone, without a setting |
| Q2 | The rest of `ring`'s uses move to `aws-lc-rs`, so that there is one library | Q1 | Nobody |
| Q3 | Verifiers accept ES384, ML-DSA and `ou_sig_v` 4, with the result "not checked" where there is no secret: Rust, CLI, both SDKs, shared test files. The change to RFC-0001 | ADR-0047 step 13a (built), Q2 | Verifiers. No server issues them |
| Q4 | The second signature on the audit chain, the switch, `audit verify`, both SDKs' export checks | Q3, KMS plan PR 4 (the set of audit keys) | Operators who set the key |
| Q5 | An ML-DSA issuer key from a file, issuing `ou_sig_v` 4, `audit_key_path`, the size limits, the proxy guide | Q3, KMS plan PR 4 | Operators who set the key |
| Q6 | Client assertions, identity providers' tokens and DPoP proofs with ML-DSA | Q3 | Operators who allow it |
| Q7 | Key services: OpenBao and Vault Enterprise, AWS KMS (with `EXTERNAL_MU`), Google, PKCS#11. ES384 there too, and delegated ML-DSA keys | Q4, Q5, ADR-0047 step 13b, each backend | Operators there |
| Q8 | ML-DSA certificates tested and documented for the server and for clients | Q1 | Organisations with their own CA |
| Q9 | `attenuo crypto report`, `require_post_quantum`, a migration guide | Q4 to Q6 | Everyone |
| Q10 | Tenants: Q4 to Q7 with keys and a secret file for each. Until then a deployment with tenancy on has Q1, Q3, Q6 and Q8 | Q4, Q5, Q7, tenancy | Operators with tenancy on |

Q1 can start at once. Q3 is released before Q5, so that verifiers can be upgraded first, a standby and the CLI among them.

**Moving a deployment** follows ADR-0047 section 8: upgrade every verifier (brokers too), put the secret file on every node, publish the new key without signing with it, wait, and switch. Take the old key out of the JWKS once its last token has expired, and keep its public key for checking the audit chain only. Only that last point makes tokens post-quantum.

**Left for later**, each with a decision of its own: combined signatures (one more row of section 1 once registered), FN-DSA when it is a standard, SLH-DSA for the audit chain, and short tokens that only point to a record in attenuo's store, which would need no signature between attenuo and its own proxy.

## Consequences

- Good, because recorded traffic is protected with an upgrade and no setting, between peers that both support it.
- Good, because a log of today can still be evidence in ten years.
- Good, because a customer can follow the rules they have: Ed25519, a NIST curve, or post-quantum.
- Good, because `ring`'s deprecated TLS provider goes away.
- Bad, because ML-DSA tokens are 3 KB larger or more. Some deployments have to raise a limit in front of attenuo, and some tokens will not pass a load balancer with a fixed one.
- Bad, because after the switch the audit chain needs two signers, and stops when either is down.
- Bad, because there are more algorithms to test, in three languages.
- Bad, because `aws-lc-rs` compiles C and assembly: a longer build, a larger binary, and one more dependency to watch.
- Bad, because ML-DSA is younger than elliptic curves. That is why the audit chain keeps both signatures, and why a new algorithm is one more row and not a new design.
- Neutral, because the covering rule and its [Lean proof](../design/lean-proof.md) say nothing about signatures.

### What it does not protect against

- Traffic that was recorded before Q1, and later traffic with a peer that does not know the hybrid group, which `prefer_post_quantum` allows.
- Tokens, while an older key is still in the JWKS (section 1).
- A verifier that fetches the JWKS over a connection whose certificate was forged. The certificates of the public web are not post-quantum yet. Where that matters, give verifiers of tokens the JWKS by another way, and verifiers of the log the hash of the audit key.
- An identity provider whose own key is broken.
- A server that is taken over. No algorithm helps there.

### Confirmation

- Q1: a handshake between attenuo and itself, and with Node.js 24, uses `X25519MLKEM768`. A client without it still connects under `prefer_post_quantum` and is refused under `require_post_quantum`. Every outgoing connection is covered by a test, Postgres included.
- Q3: the tests that ADR-0047 lists, for each new row: another algorithm's name in the header, a `kid` of another kind of key, a signature that is one byte short or long, the pre-hashed variant, a non-empty context, an `AKP` key without `alg`, one with `priv`. Published test vectors (Wycheproof, NIST ACVP) run in all three languages.
- Q4: a log whose second signatures were removed, or replaced by those of another key, is reported by the server, the CLI and both SDKs. So is a checkpoint with a good signature of one type and a bad one of the other, both ways round. A token signed with either audit key is refused, and a checkpoint signed with a token key does not count. A server past the switch refuses a delivery row, a ceiling, a record of the digests in force and an anchor with one signature. A log pruned twice before the switch verifies after it, can be pruned at an older boundary, and its old archives verify with the files that follow. An export whose start was cut off, with an anchor that has one signature, fails, also when the anchor names a sealed record that the reader cannot open. A crash before the switch commits leaves the store as it was. A new server that is stopped after its first entries and before the next checkpoint starts again. A switch that stops after its commit ships the head at the next start. A boundary checkpoint that got its second signature later is reported with its time as not confirmed. A second run is refused, and so is a first one on a log that differs from its shipped copies. Refused too is a server without the ML-DSA key on a switched log, or with it on one that was not. A takeover after the switch keeps both signatures. A JWK Set without the ML-DSA key fails under `--require`, and one with another ML-DSA key fails under `--audit-key-sha256`, also when its `kid` is the expected one. A verifier of the version before still reads what it is meant to.
- Q5: tokens of an Ed25519 issuer stay the same byte for byte. A token with a changed user and a valid outer signature is refused by the server. So are version 4 under an unknown secret and version 3 under an ML-DSA key. A takeover in the middle of each change (issuer key there and back, secret file) loses no token. A verifier without the secret returns a result that says the check was not made, and a test fails if that result can be read as a pass. The sizes in the table are measured on real tokens, and a test fails when they change.
- Each check is taken out once by hand, and a named test fails.

## Still to find out

| What | Where it matters |
| --- | --- |
| Latency, quota and price of ML-DSA in AWS KMS and Google Cloud KMS | The guide |
| Whether `aws-lc-rs` builds for every release target. A static build for x86_64 with musl does, and serves the hybrid group (2026-12-24). arm64 with musl and the two macOS targets are not tried yet | The next release |
| Whether SoftHSM or another free HSM supports ML-DSA, for tests | Q7 |
| Which algorithms the Sigstore signatures of our releases use | The last row of the first table |

## Questions for the owner

The owner approved the plan as a whole on 2026-12-24, and with it the recommendations below. Step Q5 confirms the keyed digest (question 4) before it is built.

1. **The order: TLS, audit chain, tokens?** Recommendation: yes.
2. **Ed25519 stays the default, and ML-DSA is opt-in?** Recommendation: yes, until the SDKs' platforms and common proxies cope with the larger tokens. TLS is the exception: hybrid is on by default.
3. **ES384 as one more choice?** Recommendation: yes. It is small beside ES256.
4. **`ou_sig` as a keyed digest with ML-DSA keys?** Recommendation: yes. It halves what ML-DSA adds to a token.
5. **Both signatures on the audit chain, one on tokens?** Recommendation: yes.

## More Information

[ADR-0035](0035-external-signer.md) (the external signer), [ADR-0040](0040-customer-held-encryption-keys.md) (encryption of stored content), [ADR-0041](0041-cloud-kms-and-hsm-signers.md) and its [plan](../design/kms-signer-plan.md) (key services), [ADR-0047](0047-tokens-signed-with-es256.md) (ES256, and the rules this ADR extends).

### Step Q1 as built, 2026-12-24

- **The provider** is the crate `attenuo-tls` ([ADR-0004](0004-rust-workspace-layout.md), amended): `aws-lc-rs` with the groups `X25519MLKEM768`, P-384, X25519 and P-256. That is the order of `rustls`, in which attenuo offers them when it connects. A listener takes the best of what the client offers, by the ranking of `rustls`, which has the same first two. The listeners, every HTTP client of the server, the proxy, the CLI and `attenuo-kms`, and the Postgres client use it. `ring` stays for what is not TLS, until step Q2.
- **Certificates are as before**, except that RSA keys of 2041 to 2047 bits no longer pass for 2048. `aws-lc-rs` would also accept P-521 and ML-DSA certificates and keys. The provider refuses both, since a client certificate can be a credential and Q8 decides about them with tests of their own. It also refuses a public key in a second encoding, such as a compressed curve point, because attenuo compares public keys by their bytes. Files with a private key of attenuo's own are read by `aws-lc-rs` as it is, which takes more RSA sizes, small public exponents and compressed points.
- **`key_exchange`** is in `[server.tls]`, `[admin_ui.tls]` and `[admin_ui.scim.tls]`. For outgoing connections there is no setting yet (it came the next day, [below](#outgoing-connections-2026-12-25)): they prefer the hybrid group and accept the older ones. The one of `[server.tls]` is in the `tls` digest that a takeover compares, unless it is the default.
- **The metric** is `tls_handshakes_total{key_exchange}`, for the TLS listeners together. Outgoing connections are not counted yet (since the next day they are, [below](#outgoing-connections-2026-12-25)). A client refused for its groups has a reason of its own in `tls_handshake_failures_total`.
- **Tests.** The TLS servers that the tests of the outgoing connections run against (Vault, the key URLs, the brokers, the sinks, the SIEM collector, AWS, the SPIFFE bundle endpoint, tenants' webhooks, the CLI's server, Postgres) accept `X25519MLKEM768` and nothing else, so a client that did not offer it fails them. A test reads the source for the usual ways to make a client or a TLS configuration without the provider. It is a text search, so it does not find every one. By hand, on 2026-12-24: Node.js 24.24.0 and 22.24.0 connected to a running server with `X25519MLKEM768`. OpenSSL 3.0, told to offer X25519 only, connected with it, and was refused with `"require_post_quantum"`.

### Outgoing connections, 2026-12-25

The rest of step Q1.

- **`[outgoing_tls] key_exchange`** is `"prefer_post_quantum"`, the default, or `"require_post_quantum"`. It is one setting for every connection the server makes, tenants' and Postgres included, and not one for each. A single older server would leave its own traffic open to a later quantum computer, so an operator who has to require the hybrid group has to require it everywhere. Which server is in the way is what the metric is for.
- **It is set once per process**, at start, because `reqwest` takes its cryptography from the process. A program that runs two servers with two values gets an error for the second. So does one that requires the hybrid group and installed a provider of its own with other groups. An error is better than a setting that is not kept.
- **The metric** is `outgoing_tls_key_exchanges_total{to, key_exchange}`. It is counted where the group is used, when the server has answered with its share. In TLS 1.3 that is before its certificate is checked. A resumed TLS 1.2 session has no key exchange and is not counted. `to` is a fixed list of kinds of servers. No host name is in it: that would make a series for each upstream of each tenant.
- **A takeover compares it** in the `tls` digest, unless it is the default.
- **The CLI has no setting.** It uses the hybrid group with every server that knows it. In TLS 1.3 the signature of the server and the `Finished` message of each side cover the hello messages with the groups in them, so nobody on the way can make the two take an older one ([RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) sections 4.4.3 and 4.4.4).
- **Tests.** In a process that requires the hybrid group, the HTTP client is refused by servers that know X25519, P-256 and P-384 only, in TLS 1.3 and 1.2, and a running server does not connect to such an upstream, webhook, Kubernetes API or collector. Postgres is tested the same way. The other kinds are covered by the same provider and by a source scan: the configuration of a TLS client has to name that provider, and only the listeners may name another. It is a text search, so it does not find every way around it. The label of each kind is checked in a real connection.

### Other parties' tokens, 2026-12-25

`jsonwebtoken` 12 verifies client assertions, identity providers' tokens, WAGs and actor tokens with `aws-lc-rs`. That is a part of step Q2. The algorithms in the first table of this record are the same, so nothing changes for a quantum computer: step Q6 adds ML-DSA there. `ring` stays for the tokens attenuo signs and verifies itself, DPoP proofs and the audit chain until the rest of Q2.

The four release targets, arm64 with musl and both for macOS included, build with `aws-lc-rs` (the `release-build` job of `ci.yml`, 2026-12-25). That answers the row on it under [Still to find out](#still-to-find-out).

### The rest of step Q2, 2026-12-25

`aws-lc-rs` also signs and verifies attenuo's own tokens, DPoP proofs and the audit chain, and does the HMAC, HKDF and AES-256-GCM of the sealed content ([ADR-0040](0040-customer-held-encryption-keys.md)). Nothing is built with `ring` any more, tests included, and `deny.toml` refuses it. (`Cargo.lock` still names it: cargo writes down an optional dependency of `rustls-webpki` that nothing turns on.) SHA-256 also comes from the crate `sha2`, as before. No algorithm, format or setting changes, so nothing changes for a quantum computer yet: steps Q3 to Q5 add the algorithms.

The two libraries were compared on about 105,000 inputs. Signatures, tags, derived keys and ciphertexts are the same, byte for byte where they are not random. They differ in the forms of keys they take:

- **A public key has one form.** `aws-lc-rs` also takes a SubjectPublicKeyInfo where raw bytes are meant, and the compressed and hybrid forms of a P-256 point. attenuo names a key by a hash of its bytes, so a second form would be a second name. The module `primitives` of `attenuo-token` takes the raw 32 bytes of an Ed25519 key and the uncompressed point of a P-256 key, and no other shipped code of attenuo's own gives the library a key to check a signature with (`jsonwebtoken` and `rustls-webpki` give it the keys of others). A test reads the source for that. The library also refuses an Ed25519 key whose bytes are not in reduced form, which attenuo refuses itself, as before.
- **A key file has the forms it had.** `aws-lc-rs` refuses a PKCS#8 file of version 2 that has the public key under the tag `a1`, which early writers of that version used and which every release of attenuo reads. It takes a version 2 without a public key and bytes after the end, which attenuo refuses. So `primitives` reads the file itself, by the rules of before, and gives the library the 32 bytes of the key. 3.5 million changed files got the same answer from both readers.
- **Random numbers.** `ring` asked the operating system at each call. `aws-lc-rs` has a generator in each thread. It is seeded from the operating system and from small differences in the processor's timing, at first use, after a fork and after 4,096 calls. Where the processor has an instruction for random numbers, it adds fresh ones from there at each call. When one of these sources fails it ends the process, where `ring` returned an error.
- **Keys in memory.** `aws-lc-rs` overwrites a key object when it is dropped, which `ring` did not. Where [ADR-0040](0040-customer-held-encryption-keys.md) says that the objects of AES keys keep their bytes, it speaks of `ring`.
