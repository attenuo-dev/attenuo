---
status: proposed (amendment accepted 2026-11-30, see [the amendment](#amendment-sign-after-commit))
date: 2026-11-29
decision-makers: []
consulted: []
informed: []
---

# ADR-0035. The issuer key can be held by an external signer: Vault Transit first, asked for every signature

## Context and Problem Statement

The issuer's Ed25519 key lives in a PEM file (`[issuer] private_key_pem_path`) and, once read, in the server's memory. Whoever can read that file, a backup of it, or the process memory can mint any token for any user and sign audit checkpoints over a rewritten log, offline, for as long as the key is trusted. Security teams that adopt attenuo want that key in a KMS or an HSM, so that the private key never exists on the attenuo host, access to it is granted and revoked centrally, and every use of it is logged by the key service. Without that, attenuo is refused in places that already hold every other signing key that way.

How should the issuer's signing be made pluggable, which external backend comes first, and what happens to latency and availability once a signature needs a network call?

### What the issuer key signs today

Read from the code (`attenuo-token`, `attenuo-audit`, `attenuo-server`) before this change:

| What | Where | How often | Context |
| --- | --- | --- | --- |
| Access token JWS (`alg` EdDSA) | `Issuer::mint` (`jsonwebtoken::encode`) | Every root mint and every exchange | Sync, on a blocking thread (`AppState::blocking`) |
| Originating-user signature `ou_sig` | `Issuer::issue_root_with` (detached) | Every root mint (exchanges copy it) | Same |
| Approval token JWS | `Issuer::issue_approval` | Each time a granted approval is shown (`GET /approvals/{id}` and the decision answers) | Same |
| Audit checkpoint | `Checkpoint::sign` via `DetachedSigner` | Every `[audit] checkpoint_every` entries (default 1000), every `checkpoint_interval_seconds`, `GET /admin/audit/checkpoint` on a new head | Sync, inside the audit writer's SQLite transaction, under its lock |
| Prune anchor (and the two checkpoints of a prune) | `Anchor::sign` | Each prune | Same |
| DPoP nonce key and subject digest key | `Dpop::with_nonce`, `SubjectDigest::derive` | Once at start, from the private key PEM bytes | Startup |

Two things follow. Audit records are not signed one by one: the hash chain links them and a checkpoint signs the head, so a tool call does not sign anything unless its record lands on a checkpoint boundary. And the signing calls are synchronous but already run off the async workers (token routes, approval routes and audit appends go through `AppState::blocking`), so a blocking network call fits where they are.

Verification never needs the private key: the server, the SDKs (`sdk/python`, `sdk/typescript`) and `attenuo audit verify` check Ed25519 signatures against the JWKS (`/.well-known/jwks.json`), whose `kid` is the first 16 bytes of the SHA-256 of the key's SubjectPublicKeyInfo, base64url. `POST /admin/keys/reload` swaps the signing key and the verifying set in one snapshot and refuses to drop the current key or a key that signed the audit log.

## Decision Drivers

- The private key never exists on the attenuo host when an external signer is configured.
- With no external signer configured, behaviour is byte for byte what it was: the same tokens, checkpoints, nonces and digests from the same key file, the same errors.
- Fail closed: no token is issued, and no decision is recorded past the signed checkpoint bound, without a signature that verifies.
- Every signature an external backend returns is checked against the key's known public key before it is used.
- No change for verifiers if at all possible: the token format, the JWKS, the SDKs and the audit verifier stay as they are.
- No heavy SDK dependency tree. The workspace already has `reqwest` (rustls), `ring` and `tokio`.
- Testable in CI without a cloud account, over real HTTP against a fake in the test tree.
- Follow the repo's secret handling ([ADR-0030](0030-upstream-credentials.md)): no secret in the config file, `*_env` names a variable, `*_path` names a file with the TLS key file rule.
- A reviewable change: the abstraction and one backend, with an honest list of the rest.

## Considered Options

How signing is split between the host and the external key:

- A. Ask the external signer for every signature (tokens, `ou_sig`, approval tokens, checkpoints, anchors).
- B. A subordinate key in memory, certified by the external key, signs everything; the external key signs only the certificates.
- C. Sign only audit checkpoints externally; tokens keep the file key.

Which backend first:

- HashiCorp Vault Transit.
- AWS KMS.
- Google Cloud KMS.
- Azure Key Vault.
- PKCS#11 (an HSM through its vendor library).

## Decision Outcome

Chosen: option A with **HashiCorp Vault Transit** as the first backend, behind a signer trait in `attenuo-token` shaped so that a cloud KMS can follow.

### Why A

- It is the only option that keeps the private key off the host entirely. Option B puts a usable signing key back in process memory: a memory dump gives an attacker a key that signs offline, with no KMS log, until its certificate runs out. That is the exact thing the security teams want gone. Option C leaves the token key, the most valuable one, on the host.
- Nothing changes for verifiers. The external key is an Ed25519 key, the JWS is the same bytes a file key holding the same private key would make (Ed25519 is deterministic, and the issuer puts the JWS together the way `jsonwebtoken` does; a unit test checks the two are equal), and the `kid` is computed from the public key as before. The SDKs and `audit verify` are untouched. Option B needs a certificate format, a new `kid` scheme or a chain in every token, and changes in both SDKs and the audit verifier.
- Revocation is immediate: once Vault refuses the token, no new signature exists. With B, the subordinate key keeps signing until it expires.
- Every signature is a Vault request, so Vault's audit device has one entry per token minted and per checkpoint. An operator can reconcile the two after an incident.
- The cost is small where it lands. A tool call signs nothing (audit records are hash-chained, not signed one by one). A root mint signs twice (`ou_sig` and the JWS), an exchange once, a checkpoint once per `checkpoint_every` entries. Verification stays local and free.

The cost of A is latency and availability on the mint path, handled below. Option B stays a possible follow-up for a deployment whose mint rate a network signature cannot carry, with its trade-off stated.

### Why Vault Transit first

| Backend | Ed25519 | API from the workspace | Fake for CI | Verdict |
| --- | --- | --- | --- | --- |
| Vault Transit | Yes, key type `ed25519`, pure Ed25519 over the input (from memory, see below) | Two JSON calls over HTTPS with a header token: `reqwest` is enough | Easy: two routes | First |
| Google Cloud KMS | Probably yes (`EC_SIGN_ED25519`); not verified | JSON over HTTPS, but an OAuth2 access token is needed (metadata server or a service account JWT) | Moderate | Next; the trait fits |
| AWS KMS | Ed25519 keys were probably added in late 2025 (`ECC_NIST_EDWARDS25519`, `ED25519_SHA_512`); not verified. RAW messages are limited to 4096 bytes, and a token's signing input can be longer (a deep chain), which would need the pre-hashed variant that pure Ed25519 verifiers do not accept | JSON with SigV4 request signing, doable by hand with `ring` HMAC, no SDK | Moderate | After the limit is checked |
| Azure Key Vault | No Ed25519, from memory (EC P-256, P-384, P-521, P-256K, RSA) | JSON over HTTPS with Entra ID tokens | Moderate | Needs ES256 end to end (below) |
| PKCS#11 | `CKM_EDDSA` in PKCS#11 3.0, HSM support varies | A C library through FFI: new dependency and `unsafe` | Needs SoftHSM in CI | Later |

Vault Transit supports Ed25519, which keeps the token format, JWKS and every verifier as they are. Its API is two small JSON calls that the existing `reqwest` client makes; no SDK is added. It is widely deployed on premises, where the HSM question is often answered by Vault itself (Vault Enterprise can seal with an HSM and offers managed keys). And the fake is two routes over real HTTP.

A backend that needs ES256 (P-256) is not a small step. The token `alg`, the JWKS key type, `ou_sig`, the checkpoint and anchor signatures, the verifiers in both SDKs and the audit verifier would all have to take a second algorithm. That is a follow-up of its own; this change does not start it, and a non-Ed25519 Vault key refuses to start.

### The abstraction

In `attenuo-token` (`src/signer.rs`):

```rust
pub trait ExternalSigner: Send + Sync {
    fn backend(&self) -> &'static str;          // "vault"
    fn public_key(&self) -> [u8; 32];            // raw Ed25519 key of the signing version
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError>;
    // `sign`, with no wait past `deadline`; the default calls `sign`.
    fn sign_by(&self, message: &[u8], deadline: Instant) -> Result<Vec<u8>, SignerError>;
}
```

`SignerError` carries a fixed `kind` (`unavailable`, `timeout`, `denied`, `bad_response`, `bad_signature`) and a detail that never holds a credential. `Issuer::with_external_signer(config, signer)` builds an issuer whose key is `IssuerKey::External`; `Issuer::from_pem` and `Issuer::generate` build `IssuerKey::File` as before. Every signature of an external key goes through one function that checks it against the public key with `ring` before returning it, so a backend that returns a wrong signature (another key, a flipped bit, a wrong length) yields `TokenError::Signer`, never a token. A file key takes exactly the code path it took before, through `jsonwebtoken::encode` and the in-memory key.

The trait is synchronous. Minting, audit appends and the approval token's signing run on blocking threads (the approval answer to a delegation token was moved there for this), and a synchronous trait keeps `Issuer`, `DetachedSigner` and the audit log's API as they are, apart from `DetachedSigner::sign`, which now returns a `Result` (a file key never fails). The Vault backend runs its HTTP calls on a thread of its own with its own single-thread tokio runtime, and `sign` waits for the answer with a bound, so it works from a blocking thread and from startup. Should a call ever come from a worker of a multi-thread runtime, it waits through `block_in_place` so the runtime can move its other tasks; no path is known to do that now. A GCP or AWS backend implements the same three methods, and `sign_by` when it can wait. `DetachedSigner::within(deadline)` gives every signature made through it one deadline: the issuer does not ask the signer once it has passed (a `timeout`), and asks it to answer by then otherwise.

Errors: `TokenError::Signer` and `AuditError::Signer` are new. The server answers both with `503 temporarily_unavailable`, `code` `signer_unavailable`, and logs the kind and detail.

### The Vault backend

Configuration, `[issuer.vault]`, exclusive with `private_key_pem_path` (both refuse to start):

```toml
[issuer.vault]
address = "https://vault.internal.example:8200"   # http:// only to a loopback address
mount = "transit"                                 # default
key = "attenuo-issuer"
key_version = 1                                   # required: a number, or "latest"
expected_kids = ["<kid of version 1>"]            # required: the versions to trust
# namespace = "team-a"                            # X-Vault-Namespace
token_path = "/vault/secrets/token"               # or token_env = "VAULT_TOKEN"
# ca_pem_path = "/etc/attenuo/vault-ca.pem"
timeout_ms = 1000                                 # default
max_attempts = 2                                  # default
```

At start (`external_signer::vault::connect`): check the section, read the token, build the client, read the key (`GET /v1/<mount>/keys/<key>`), refuse a key that is not `ed25519`, does not say `derived: false` (a missing member is refused: from memory Vault always sends it, and a key that signs under a context would sign other bytes than attenuo asked for), has a version whose public key is weak (below), or lacks the version asked for, hold the versions to the pins (below), then run the self-test (below). Every request carries `X-Vault-Request: true`, which a Vault Agent or Vault Proxy listener with `require_request_header` asks for and Vault ignores. Each signature is `POST /v1/<mount>/sign/<key>` with `{"input": <base64>, "key_version": <n>}`. The version is always sent, so a rotation in Vault never changes the signing key behind the server's back; the answer must be `vault:v<n>:<base64>` for that same `n`, and its 64 bytes must verify under version `n`'s public key, checked by the backend and again by the issuer.

**Authentication: a token, from a file or a variable.** The minimum that is honest and secure is a Vault token that attenuo reads and never writes: `token_path` (the sink file of a Vault Agent that logs in with Kubernetes, AppRole or any other method and renews the token) or `token_env`. Exactly one, never in the file, with the ADR-0030 rules: `token_env` must look like a variable name and is never printed (`Debug` says `[redacted]`, the serialized config holds a digest), `token_path` must not be open to others. When Vault refuses the token (`401`, `403`), a token file is read again and the request is sent once more, so a token the agent replaced works without a restart. Native Kubernetes and AppRole login, with renewal, are follow-ups: they add a login flow, lease handling and a second secret to protect, and Vault Agent already does all of it well. The token's policy needs only `read` on `<mount>/keys/<key>` and `update` on `<mount>/sign/<key>`.

**TLS.** `https://` is required, except `http://` to a loopback address written as one (`127.0.0.1`, `[::1]`: a Vault Agent listener on the same host). The name `localhost` is not taken for cleartext: it resolves through the host's resolver, which may not keep it on the host. With `ca_pem_path` the client trusts only those CAs for Vault, not the built-in web PKI roots: for the service that holds the signing key, a public CA should not be able to stand in. Redirects are never followed, and a loopback Vault is never reached through a forward proxy.

**Pinned keys.** Vault is not trusted to say which keys are the issuer's. Without pins, whatever answered at `address` (a compromised Vault, a wrong address or mount, a man in the middle where no `ca_pem_path` is set and a public CA can be fooled, or anyone with write, import or restore rights on the Transit key) would decide the key the issuer publishes and checks its own signatures against, at the next start or reload. So `[issuer.vault] expected_kids` is required: the `kid`s of every version attenuo may trust. The signing version's `kid` must be listed, or the start and the reload are refused with a message that names the `kid` Vault answered with. A version Vault lists whose `kid` is not listed is left out of the JWKS, with a warning naming it. A listed `kid` that no listed version has is a warning, not a refusal, since a version leaves the listing when it is trimmed or below `min_decryption_version`. With `expected_kids = []` the start is refused and names the `kid` of every version Vault lists: that is how an operator learns them over the same client, and the guide tells them to check the value from a session they trust, since that answer is only as good as the connection it came over. The guide also gives an `openssl` pipeline that computes a `kid` from the base64 public key `vault read` shows, with octal `printf` escapes (`dash` does not understand `\x`) and a known answer to check it with; a test holds the pipeline's prefix and the known answer to the server's `kid`. The feature is unreleased, so the safe choice is the only one: there is no way to run without pins.

**Weak public keys.** `ring` verifies against any 32 bytes. Under the identity point (`01 00..00`), the constant signature `R` = identity, `s` = 0 (`01 00..00 || 00..00`) verifies for every message, so a signer that names that key passes the self-test (two equal signatures that verify) and every later check. `attenuo_token::is_weak_ed25519_key` refuses the eight points of small order (with either sign bit) and every encoding whose y is not reduced (y at least p); `parse_key` refuses a listing with such a key, and `PublicKey::from_raw`, which every key the issuer takes from outside goes through, refuses it again. The public PEM files of `previous_key_paths` go through the same function and are now checked too. Not fixed here, since they are other functions: the Ed25519 keys of IdP and actor JWKS (through `jsonwebtoken`), of client JWKS for `private_key_jwt`, and DPoP proof keys (`attenuo_token::dpop`) take raw keys without this check. For those the holder of the JWKS or proof chooses the key and could sign anyway, so a weak key only turns their own binding into something anyone can forge; it is worth the same check as a follow-up.

**Key versions, `kid`s and rotation.** The `kid` of a version is the existing `kid` of its public key, so a Vault version is an ordinary entry in the JWKS. `key_version` is required: a number, or `"latest"` for the key's `latest_version` at each start and reload. Required, because with replicas `"latest"` lets a replica that restarts after a rotation sign with a version the others do not publish yet; a number makes signing with a new version a step someone writes down. Every pinned version Vault lists is a verifying key, after the signing one, followed by `previous_key_paths`. A new version's `kid` exists only once Vault has made it, so a rotation is: rotate in Vault (nothing changes in attenuo: the new version is not pinned), pin the new `kid`, reload every replica (published, not signing), wait for JWKS caches, set `key_version` to the new version, reload again. The reload connects again, reads the versions, runs the self-test and swaps the keys in one snapshot, with the existing refusals (`keys_reload_drops_current`, `keys_reload_drops_audit_key`). It puts the new connection in force even when the keys are the same, so a new token file, CA file, address or timeout is picked up. A version is retired in this order: its public key into a PEM file of `previous_key_paths` and a reload on every replica, then a wait for the tokens it signed to expire, and only then `min_decryption_version` raised or a trim in Vault, the `kid` unpinned, and a reload. In the other order the reload and the start refuse while the log holds checkpoints the version signed. A test checks that start and reload go through in this order. Transit's `auto_rotate_period` should not be set on the key: rotations would happen with nobody to pin them, and with `"latest"` the next start or reload would be refused. A `key_version` Vault no longer lists is refused with a message that says why it may have gone. A reload that cannot use Vault is refused `422 keys_signer_failed` and changes nothing. Moving from a key file to Vault is: drop `private_key_pem_path`, add `[issuer.vault]`, list the old key file in `previous_key_paths`, reload or restart.

**The audit log's keys at start.** A start with an external signer is refused when the log holds checkpoints or anchors signed by a `kid` that is not among the verifying keys, since `audit verify` would then fail. With a key file that is an explicit edit of `previous_key_paths`; with Vault, a version trimmed in Vault, or not pinned, would drop one without anyone asking, which is why the start refuses rather than warns. A keys reload already refused it (`keys_reload_drops_audit_key`). The way out is to pin the `kid` while Vault still lists the version, or to put its public key in `previous_key_paths`.

**DPoP nonces and subject digests.** Both were keyed by the bytes of the private key PEM, which an external key does not have. For an external key the issuer signs a fixed message under the reserved context `attenuo-signer-secret-v1` once at start, and that 64-byte signature is the secret material in place of the PEM. It is the same on every replica and restart (Ed25519 is deterministic; the self-test checks that), it is never published, and only whoever can ask Vault to sign can compute it. A file key keeps using its PEM, so its nonces and digests are unchanged. The contexts that start with `attenuo-signer-` are reserved: `DetachedSigner::sign` refuses them as it refuses `attenuo-ou-`, so no other caller of the key can produce this signature. Vault's audit device HMACs response fields by default; an operator must not list `signature` in the mount's `audit_non_hmac_response_keys`, or this secret would be in the audit log in clear.

### Latency, availability and failing closed

The [amendment](#amendment-sign-after-commit) of 2026-11-30 moved the checkpoint signatures out of the audit log's transactions. This section describes the design before it; the amendment says what replaced each part.

**Where the time goes.** A root mint waits for two Vault round trips, an exchange for one, a granted approval's answer for one, an audit checkpoint for one. On a LAN a Transit signature should take a few milliseconds. That has not been measured, and a benchmark against a real Vault is a follow-up. A checkpoint is signed inside the audit writer's transaction, so every `checkpoint_every` entries the writer holds its lock for one Vault round trip and other appends wait that long.

**Timeouts and retries.** Each request has `timeout_ms` (default 1000, connection included). A signature is asked up to `max_attempts` times (default 2) when Vault cannot be reached, times out, redirects, or answers `429` or `5xx`, with a jittered pause between attempts (half to all of 25, 50, then 100 ms). A signature is idempotent (deterministic, no side effect in Vault but its audit entry), so retrying is safe. A `4xx` is not retried, a signature that does not verify is never retried, and a refused token gets one more try only after a token file changed.

**The bound on one signature, and on one transaction.** A checkpoint is signed inside the audit writer's transaction, and the lease store shares the SQLite file, so a revocation or a lease registration waits behind a slow signature for the write lock (in one process through the stores' write gate; another process up to the 5 s busy timeout, after which it fails). So `timeout_ms` x `max_attempts` plus the longest pauses (100 ms each) may be at most 2500 ms, checked when the config is read (the defaults give 2100 ms), and one call has a hard deadline at that sum: an attempt that would start after it is not made, the wait for one is cut at it, and a re-read token counts within it. The wait for the signer thread is the request's `timeout_ms` plus 50 ms, as a backstop.

A bound per signature is not a bound per transaction: a prune signs up to three times in one transaction (the head's checkpoint, the anchor, the checkpoint after), and an append batch of up to 256 records signed one checkpoint per multiple of `checkpoint_every` it reached. So each write transaction of the audit log has one budget, `attenuo_audit::SIGNING_BUDGET` (2500 ms, from when the transaction holds the lock), shared by every signature in it through `DetachedSigner::within`; when it is spent the transaction fails as a signer failure does and rolls back. And an append batch signs one checkpoint at most: a checkpoint is owed whenever a multiple of `checkpoint_every` after the newest checkpoint has none, and it is signed at the last multiple the batch reaches, or at its head when the missed multiple came before the batch (after a gap, below). A checkpoint made between boundaries (by the timer or an admin call) covers the multiples before it, not the next one. The verifiers (`audit verify`, `verify_chain_signed`, both SDKs) check each stored checkpoint wherever it is and count the entries past the last one as the unsigned tail; none expects a checkpoint at every multiple, so this needs no format change. Tests with a Vault that signs, slowly, show a prune giving up at the budget and a batch across many boundaries signing once, with a revocation sent meanwhile answered within the budget.

**Failing fast.** Without more, every append queued at the boundary during an outage would wait the full bound in turn, each holding the writer, and requests would pile up. After a failed signature, every signature fails at once for 2 s (`signer_fail_fast_total`, a warn line when the window opens and an info line when it closes); then one request is let through as a probe, the others still failing at once while it runs, and its result closes or opens the window again. Only the probe's own end lets the next probe through (a guard that is dropped also when the probe unwinds): a signature that was already in flight when the window opened, and ends while the probe runs, does not. At the onset of an outage, the requests already waiting on Vault are not cut short: each waits its full bound before it fails, and the window opens with the first of them. `/readyz` reports `checks.signer` (`ok` or `failing`, from the last signature asked of Vault) without changing `ready`: tokens already issued still verify, and every replica shares the one Vault, so taking them all out of rotation would only add a second outage. It is that server's view of its last signature, not a check of its own, and it is logged when it changes, not on every probe.

**Revocation during an outage: the checkpoint slack.** A lease revocation takes effect while Vault is down and the log is at a checkpoint boundary, and none waits near the busy timeout. Its record should still be in the log, so that the log shows who revoked what during the outage. So an operator's defensive and recovery actions, which take effect before their record is written, append it with `SqliteAudit::append_with_slack`: a lease revocation (by id and by selector) that revoked a lease, a keys reload that put something in force, and an operators or agents reload that only takes away. An operators reload only takes away when every operator it leaves is one in force with the same token, the same or a lower role and an `expires_at` no later (none that expires is made one that does not), and `[admin] token` is the same; an agents reload when no entry of `[[agents]]` or `[[peps]]` is added or changed, setting for setting and file content for file content. Anything the comparison is unsure of counts as widening. Without that, a leaked operator token or agent credential could not be removed during an outage: both reloads would refuse, a restart is refused while Vault is down, and a keys reload does not touch them. When the checkpoint the batch owes cannot be signed, such a batch is written without it, up to `min(64, checkpoint_every)` records counted from the missed boundary (that entry included). Every other append owes the checkpoint from that boundary on and fails, so the log never holds `checkpoint_every + min(64, checkpoint_every)` or more entries past its newest signed checkpoint. The slack is fixed, not configurable. The audit log checks the record too (`slack_eligible`: server `attenuo`, decision `allow`, reason `admin_action`, subject `urn:attenuo:admin` or `urn:attenuo:admin:<name>`, and kind `lease_revoke` with tool `admin.lease.revoke`, or kind `admin` with tool `admin.keys.reload`, `admin.operators.reload` or `admin.agents.reload`), and a batch uses the slack only when every record in it may; a mixed batch is retried a record at a time, as any failed batch is. The records of a block and of a delete by the console's identity provider may use it too ([ADR-0045](0045-saml-and-scim-for-console-operators.md), tools `admin.console.accounts.deactivate` and `admin.console.accounts.delete`), because the access is gone when they are written, but only when the person could sign in before the call, or a session ended. So may those of its change or delete of a group (`admin.console.groups.change` and `admin.console.groups.delete`), but only when a session ended. A large sync that switches many people off can spend the slack during an outage. Nothing an agent or an unauthenticated caller can cause uses it, and neither does an action that changed nothing (a revocation that revoked no lease, a reload with nothing new): its record is appended as any other, and when that fails it is logged and counted as below. Past the slack, the action still stands (undoing a revocation is the unsafe direction, a keys reload is how a failing signer is put right, and a removed credential must stay removed), its answer has `"audit_id": null`, the record it would have had is logged at error level with its arguments and the operator, and `admin_actions_unaudited_total{tool}` counts it. When Vault answers again, the next append signs a checkpoint of its head at once, not at the next multiple, so the gap is covered as soon as it can be.

Other admin actions do not take effect without their record: a policy reload, and an operators or agents reload that adds or widens anything, writes its record first and changes nothing when it cannot (`admin_action_not_audited`, 503 when the log is at a checkpoint the signer cannot sign, 500 otherwise), as the TLS certificate reload already did. The record and the swap run as one task on the blocking pool that owns the reload's lock, as the TLS reload does, so a client that goes away while the record waits on the signer cannot leave a record of a reload that was never applied. A budget refund is the exception left: the refund is a transaction of the lease store and its record one of the audit log, so writing the record first could leave a record of a refund that then failed, and undoing a refund has no code. It still stands with `"audit_id": null`, and the record it would have had is logged and counted as for a revocation past the slack; making the two one transaction is a follow-up.

**What fails, exactly.**

- Startup: Vault unreachable, the token refused, the key wrong or not pinned, or the self-test failing stops the server with a message that says which, never the token.
- A token request (`POST /token`, IdP intake, `POST /admin/root-token`) whose signature cannot be had answers `503 signer_unavailable`. No token is issued; nothing is half issued (the signature comes before the token exists). An exchange refused this way is not audited as the caller's refusal (it was `exchange_refused` before the review; it is now a server fault, like a key error); hop 0 and the root mint already wrote no record for it.
- An approval whose token cannot be signed is shown without `approval_token`, and the failure is logged. That was already the behaviour for a signing error; the call it approves cannot be made without the token, so this fails closed too.
- An audit append whose batch reaches a checkpoint fails whole and rolls back, so the decisions in it are refused (`audit_error`, the existing fail-closed reason). Appends that do not reach a boundary are written. So while Vault is down, tool calls with valid tokens go on (verification is local) until the log is at the boundary, and then every decision is refused until Vault answers again. With the slack above, the log never holds `checkpoint_every + min(64, checkpoint_every)` or more entries past its last signed checkpoint, and only the operator actions above go past the missed boundary. `GET /admin/audit/checkpoint` answers `503 signer_unavailable`. The timer behind `checkpoint_interval_seconds` logs the failure and tries again at its next tick.
- In-flight requests when Vault goes down: a request waiting on a signature gets its answer within the bound above, as a `503` or `audit_error`. Requests already answered and tokens already issued are unaffected; tokens stay valid until they expire, since verification needs only the public key.
- A keys reload while Vault is down is refused and keeps the keys and the connection in force.
- A standby node's redirect is not followed; the error names the address it pointed to, so the operator can point `address` at the active node or a load balancer.

**Startup self-test.** The issuer signs `attenuo-signer-self-test-v1` (framed with the `kid`) twice, checks both signatures against the public key, and checks they are equal. That catches a wrong key, a wrong encoding, a non-pure Ed25519 variant and a backend that does not sign deterministically (which would break nonces across replicas), before the server serves anything.

**Metrics.** `signer_requests_total{result}` with `ok`, `unavailable`, `timeout`, `denied`, `bad_response`, `bad_signature`, and `signer_request_duration_seconds` (retries included). Both are written at zero with a key file. Alert on any result but `ok`, and on the duration.

### Threat model

What this protects:

- The private key cannot be copied from the attenuo host: not from disk, a backup, a container image, the config, a core dump or the process memory. A stolen disk or backup yields no signing key.
- Access is revocable and central: revoking the Vault token or its policy ends the host's ability to sign at once, and no signature made after that exists.
- Every use is logged at Vault: one audit entry per token minted and per checkpoint, with the token's accessor and the time, which can be reconciled with attenuo's own log.
- A Vault that answers with a wrong signature (or a network path that changes one) cannot make attenuo issue or store it: every signature is checked against the pinned version's public key first, and a key under which signatures verify for any message (a point of small order) is refused when it is read.

What it does not protect:

- A compromised attenuo host, or anyone who holds the Vault token, can ask Vault to sign anything while the token works: mint tokens for any user, sign approval tokens, sign checkpoints over a rewritten log. The protection is that this stops when the token is revoked and that each signature is in Vault's log, not that it cannot happen. Tokens minted meanwhile stay valid until they expire unless their leases are revoked.
- The Vault token (in the file or variable, and in memory), the DPoP nonce key and the subject digest key (in memory) are still on the host.
- The Vault token is copied into a new header value for each request to Vault, and that copy is not zeroised when it is dropped, so it can stay in freed memory for a while.
- The DPoP nonce key is made with the signing version the replica started on, so during a rotation two replicas restarted on different versions have different nonce keys, and a nonce one of them issued is refused by the other until both run the same version.
- The public keys come from Vault at start and at each reload, held to `expected_kids`. Whoever can rotate, replace, import or restore the Transit key in Vault can make Vault answer with a key of their choosing, and that stops attenuo from signing, but the key is not trusted until the operator pins its `kid`. The pin is only as good as the operator's check of the `kid`.
- Vault becomes part of the trusted base and of availability: Vault down means no new tokens, and decisions refused once the log reaches a checkpoint boundary.

## Consequences

- Good, because the issuer key can live in Vault with no change to tokens, the JWKS, the SDKs or the audit verifier, and the file key path is unchanged byte for byte.
- Good, because every external signature is verified before use, by the backend and again by the issuer, and the self-test catches a wrong key or encoding at start.
- Good, because the trait is three methods, and a GCP or AWS backend is a new module behind it.
- Bad, because a root mint waits for two Vault round trips and an exchange for one, and a checkpoint holds the audit writer's lock for one.
- Bad, because Vault becomes a dependency of availability for minting, and of the audit log at checkpoint boundaries.
- Neutral, because `DetachedSigner::sign` now returns a `Result` and `TokenError` and `AuditError` have a new variant (`Signer`), which breaks code that matches them exhaustively.

### Confirmation

- `attenuo-token` unit tests: an external JWS is byte for byte the `jsonwebtoken` JWS of the same key; external tokens verify under the file key and exchange; another key's signature, a flipped bit, a short signature or a failing signer mint nothing; the self-test and the secret material, and its determinism check on its own (`ring` cannot make two different valid signatures of one message); reserved contexts panic; the eight small-order encodings with either sign bit and every unreduced y are weak, real keys are not, `ring` accepts the identity probe, and a signer that names the identity point, or a previous key that is one, is refused at load.
- `attenuo-audit`: with an external signer that is down or answers with another key's signature, an append that reaches a checkpoint fails and writes nothing, appends before the boundary are written, and the log recovers and verifies when the signer does. A batch across several boundaries signs only the last; a prune with a slow signer gives up at the transaction's budget and writes nothing; the slack takes only allowed revocation and keys reload records of the server, only `min(64, every)` of them, and only in a batch made of them alone; the next append after a gap checkpoints its head; `from_jwks` refuses a weak key and a `kid` that is not its key's.
- `attenuo-server` `tests/vault_signer.rs`, against `tests/fake_vault` over real HTTP and HTTPS (keys and tokens made at run time): signing of tokens and checkpoints with JWKS and checkpoint verification; Vault down and `503`; recovery; a slow Vault timing out within the bound; wrong signatures (another key, a flipped bit, another version) refused and counted; one retry; a refused token read again from its file; rotation and reload, a reload with Vault down refused, pinning back a version; a key file retired for Vault; HTTPS with a private CA, and no start without it; startup refusals (wrong token, both key sources, no pins with the kid named, a signing key that is not pinned, the identity point, unknown version, non-Ed25519 key, failing self-test, unknown mount, a standby's redirect, nothing listening, a token file open to others, cleartext off loopback, a wait above the bound before anything is asked of Vault); rotation with pins (an unpinned version left out, then published, then signing); `"latest"` refused until the new version is pinned; a version that signed the log refused at reload and at start once Vault stops listing it, and a pinned `key_version` it no longer lists; a reload that puts a new CA file in force with the same keys; the fail-fast window (no request to Vault inside it, one probe after it) and `/readyz`; redirects not followed; an answer past 256 KiB not read; `X-Vault-Request` on every request; a revocation while Vault is down at a checkpoint boundary, and the log recovering; an approval token signed by Vault, and none while Vault is down. Server unit tests: the pin rules, the wait bound and the backoff range, strict key answers (`derived` required, weak keys), and an exchange's signer failure not audited as the caller's refusal.
- The existing tests pass unchanged, apart from one `.unwrap()` on `DetachedSigner::sign`, the new variant in the audit error classification test, and `[issuer.vault]` in the reference config; the guards for error codes, metrics and config keys cover the new ones.

## Pros and Cons of the Options

### A. Every signature from the external signer

- Good, because the key never exists on the host, revocation is immediate, every use is logged, and verifiers do not change.
- Bad, because each mint and checkpoint waits for the network, and an outage stops minting.

### B. A subordinate key certified by the external key

- Good, because signing stays local and fast, and the external key is needed only every few hours.
- Bad, because a usable signing key is in process memory again, signs offline until its certificate expires, and leaves no trace at the KMS.
- Bad, because verifiers must learn and check a certificate: a token or JWKS format change in the server, both SDKs and the audit verifier.

### C. Only checkpoints signed externally

- Good, because the hot paths do not change.
- Bad, because the token key, the one that mints access for any user, stays on the host. It does not meet the goal.

## More Information

### Not done here (follow-ups)

1. Native Vault auth (Kubernetes, AppRole) with token renewal, for deployments without Vault Agent.
2. A Google Cloud KMS backend (Ed25519), then AWS KMS once its Ed25519 support and the 4096-byte RAW limit are checked against the token sizes attenuo can produce.
3. ES256 (P-256) end to end, for Azure Key Vault and HSMs without EdDSA: token `alg`, JWKS EC keys, `ou_sig`, checkpoint and anchor signatures, both SDK verifiers and the audit verifier.
4. PKCS#11.
5. A budget refund and its audit record in one transaction, so that a refund whose record cannot be written is not applied either (above).
6. The weak-key check for IdP, actor and client JWKS and for DPoP proof keys.
7. ~~Sign checkpoints after the audit transaction commits instead of inside it.~~ Done: see the amendment below.
8. ~~Cache an approval's token, so polling a granted approval does not ask Vault each time.~~ Done: see [PR 11 of the KMS signer plan](../design/kms-signer-plan.md#pr-11-cache-approval-tokens).
9. Measure the latency of a mint and of an append at a checkpoint against a real Vault.

### Amendment: sign after commit

Status: accepted, 2026-11-30. Proposed by [ADR-0037](0037-postgres-and-high-availability.md), section 6, and made for SQLite in PR 4a of the [Postgres and HA plan](../design/postgres-ha-plan.md).

Checkpoints are signed after the commit of the entries they name, with no transaction open and no lock held while the signer works, and stored by seq. The checkpoint bytes, the formats and the verifiers do not change: a checkpoint at a boundary signs the same `[seq, head_hash, at, kid]` as before, with the boundary entry's own time.

1. `SIGNING_BUDGET` (2500 ms) bounds one signature (a checkpoint or an anchor), and how long an append batch waits for the signer. It no longer bounds a write transaction, since no transaction signs.
2. The bounds are counted from the newest checkpoint, whatever made it (a boundary, the timer, `GET /admin/audit/checkpoint`, a prune), not from the missed multiple of `checkpoint_every`.
3. An append batch makes no signature. Ordinary records are taken while the tail stays under `checkpoint_every + min(64, checkpoint_every)` entries past the newest checkpoint. That prefix commits. The rest waits for the signer, at most `SIGNING_BUDGET` for the whole batch, and is committed again; once the wait fails it is tried record by record, so its `slack_eligible` records may go `min(64, checkpoint_every)` further.
4. The bound "never `checkpoint_every + min(64, checkpoint_every)` or more entries past the missed multiple" becomes "never `checkpoint_every + 2 x min(64, checkpoint_every)` or more entries past the newest checkpoint". At the default `checkpoint_every` of 1000 that is at most 1,127 unsigned entries instead of 1,063. Ordinary records stop at 1,063. The tamper bound is larger: see the [threat model](../spec/threat-model.md).
5. One signer thread per store is level-triggered: each pass derives what is owed from the store (the "after" checkpoint of the newest prune, the last multiple of `checkpoint_every` past the newest checkpoint, or the head when that multiple was there already when the thread last looked, and a checkpoint of the head when one was asked for). A commit that owes a checkpoint wakes it; while its last pass failed it tries again every second, so the head is checkpointed as soon as the signer answers, with no append. It runs a pass at start, so a checkpoint owed when the process stopped is signed then. Its requests go through the same fail-fast window as every other signature.
6. A pass stores what it signed in one transaction under the write gate, committed with `synchronous=FULL`, and only then calls the checkpoint hook (the sink). Before storing, it checks each signature against the store as it is then: the `kid` must be the key in force (a key swapped meanwhile is not stored), and the entry at the seq must still have the hash that was signed. The key is held (a read lock) from that `kid` check to the commit, and a prune holds it the same way around its transaction, so a key swap waits for them and nothing signed by a retired key is stored after the swap returns. It inserts with `INSERT OR IGNORE` and reads the row back: the same seq and hash returns the stored row, another hash at that seq is reported as corruption and neither is used.
7. The timer and `GET /admin/audit/checkpoint` ask the signer thread and wait for its pass, at most `SIGNING_BUDGET`; they do not sign in their own transaction. The endpoint answers `503 signer_unavailable` when the pass gave no signature in that time.
8. A prune signs its "before" checkpoint and its anchor before its transaction, each within its own `SIGNING_BUDGET`, and the signer thread signs its "after" checkpoint after the commit. Inside the transaction every guard is checked again against the store, and so are the values it signed: the boundary, the previous anchor, the head and the key. Any change refuses the prune with nothing written. The prune holds the store's connection (not a transaction, not the write gate) from its first read to its commit, so appends on that store wait for it at most `2 x SIGNING_BUDGET`; other writers on the file (the lease store) do not wait.
9. `cluster.promote` is in `SLACK_TOOLS`, and its record may use the slack only when its reason is `promote_no_config_drift` (no configuration digest differs from the old leader's). Nothing writes that record yet.
10. A slow signer no longer holds the SQLite write lock. A record appended with `append_with_slack` (an operator's revocation or reload) takes the connection itself instead of queueing behind the writer, so it commits at once even while an ordinary batch waits for the signer at the bound.
11. Dropping the store stops the thread: its last pass signs what is owed if the signer answers within `SIGNING_BUDGET`, and the drop waits at most one second more. A thread still waiting on a signer that ignores its deadline is then abandoned: it stores nothing more and exits when the signer returns.
12. The thread goes first for the store's connection: it says it wants the connection before it locks it, and appends wait (on a condition variable, holding nothing) until it has it. A commit that owes a checkpoint and wakes the idle thread also makes appends wait for it to take the connection, at most 5 ms each, so the appends that commit while it wakes up do not run the tail on; while a pass is under way (a slow signature) nothing waits. An append yields to a pass waiting for the lock at most 100 ms, so a connection held for long (a hung disk) leaves appends to their usual bounded wait (the append timeout) rather than to the signer. Without this a busy log starved it of the lock and the tail grew to the bound with a healthy signer. With it the tail stays near `checkpoint_every`; that is expected behaviour, and the bound of item 4 is still the only guarantee.
13. Two checks keep the signer from signing over a changed row. First, the rows this process handed to the thread (the newest boundary and the head its commits wrote, as `(seq, entry_hash)`, handed over under the connection's lock) must still hold that hash. They are compared in every append's transaction, before the append replaces the hand-off (the head the batch chains onto, a comparison with the `prev_hash` it read already; and, when the batch commits a new boundary, the boundary it replaces, one indexed read once per `checkpoint_every` entries), in every pass's read transaction, and in both of a prune's transactions, all under the connection's lock. A row is compared until it is at or below the lower of the newest checkpoint this process stored itself (kept in memory) and the newest checkpoint in the file: a checkpoint row this process did not store never stands in for one, and one it stored and that was deleted no longer does. A handed-over row that is gone passes only when the newest prune anchor has a `through_seq` at or past it and its signature verifies under a key this store has signed with (a prune of another handle deleted it). A checkpoint never excuses a missing row: a genuine checkpoint copied in from another history of the log would hide a truncated head. When one does not hold, the row was changed after its commit, consistently or not, and the thread latches: the append batch or prune that found it writes nothing, and every record of that batch fails (`AuditError::SignerLatched`, 500 `audit_signer_latched` at the API; the batch is not tried again one record at a time), in this process no pass signs anything again (no checkpoint at or past that seq, not even of a later head), a prune is refused, `failing` stays set with that reason (`audit_checkpoint_signer_latched`, and `/readyz` degraded), and appends go on until the log stops at its bound, where they are refused with the same error (at `checkpoint_every = 0`, which has no bound, appends go on and only checkpoints and prunes stop). There is no fallback to the head for this. Because the hash chain carries any consistent rewrite of the rows this process wrote up to the head it remembers, such a rewrite is found at the next append, pass or prune; `attenuo audit verify` cannot see it, since no checkpoint covers those rows. Second, each entry a checkpoint would sign must decode, its hash must recompute from its seq, `prev_hash` and record, and its `prev_hash` must be the hash of the entry before it (or of the checkpoint at that seq once the entry is pruned). An entry that fails this is not signed; when it is a boundary below the head, the pass notes the head as seen, so the next pass signs the head instead of retrying the bad row until the log stops at its bound (`attenuo audit verify` still reports the row); when it is the head, nothing more is signed. Each refused row is logged once, by seq and a fixed text (never its content), and counted (`audit_checkpoint_refused_rows_total`). A restart forgets what the process committed and trusts the file from the newest checkpoint to the head, which is the tamper bound of item 4; after a latch the operator compares the unsigned entries with a copy kept off the host (a clean verify does not clear it) and restores the file before restarting.
14. A pass that fails is logged when the thread starts failing and when it recovers, and the store reports whether it is failing and the unsigned tail (`audit_checkpoint_signer_failing`, `audit_unsigned_tail`, counted from the newest checkpoint of any kind, `checkpoint_every = 0` included). A panic in a pass (the signer) is caught and counted as a failed pass. A panic in a checkpoint or anchor hook, of a pass or a prune, is caught for that call alone and counted (`hook_panics`): what the hook was called for is stored already, so the pass or prune still succeeds and the other hooks still run. Neither logs the panic's message, only its type. A thread that cannot start is never started again: the signer is failing, and appends at the bound get a store error at once (500, not the signer's 503, since retrying does not help) until a restart. A latched thread still wakes every second, and signs nothing.
15. Once the signer answers again, the head is checkpointed within about 3 s at worst: the thread tries every second, and after a failed signature the Vault client lets the next one through only after its 2 s fail-fast window.
16. At `checkpoint_every = 1` the ordinary bound is one unsigned entry: each record waits for the signature of the one before it, so appends run at one signature each. Under load a record can lose the slot a checkpoint frees to another append many times; it waits and tries again until its batch's budget (2.5 s) is spent, and only then fails, with the signer's error, never as a store fault: a route answers 503 `signer_unavailable`, and a proxied call or decision is denied with `audit_error`.

Where this differs from ADR-0037, section 6, and why:

- ADR-0037 says a prune runs on the writer thread. Here it runs on its caller's thread holding the store's connection, which keeps every append of the store out for the same time, with less code. The bound on appends is the same.
- ADR-0037 inserts the "before" checkpoint before the prune's transaction. Here it is inserted inside it, so a prune refused by the second check writes nothing at all. This is the stricter reading.
- ADR-0037 has the thread look "every second while something is owed". Here it looks on every wake, and every second only while its last pass failed: a pass that succeeds leaves nothing owed but what was committed since, and that commit woke it.

### Amendment: two classes of signature, and a limit

Made for [ADR-0041](0041-cloud-kms-and-hsm-signers.md) in PR 2b of the [KMS signer plan](../design/kms-signer-plan.md). It replaces what "Timeouts and retries", "Failing fast" and "Metrics" above say on these points:

1. Every signature has a class: audit (what the audit log's signer signs: checkpoints and anchors, and on Postgres the log's delivery rows, key ceilings and records of the digests in force) or token (tokens, the originating-user block, approval tokens, the self-test, the secret material). A signature whose class is not stated is a token's.
2. The fail-fast window is per class, each with its own probe. A failed token signature no longer stops checkpoints for 2 s, and a failed checkpoint no longer stops tokens.
3. Vault's `429` has a kind of its own, `throttled` (it was `unavailable`). It is not tried again, and it opens the window of its class: asking a service that says it is asked too often makes it worse.
4. `max_signatures_per_second` (none by default) bounds what one server asks of Vault. A fifth of it, at least 2 a second, is kept for the audit class. A token signature that finds no slot fails at once; an audit signature waits for the next one, inside the 2500 ms bound of one signature. With `[tenancy.vault]` the limit is one for every signer of the server, and each tenant has a part of it. The self-test of a keys reload never waits: a slot that is not there is owed, two at most. The limit refusing a signature says nothing about Vault, so it opens no window and is not counted in `signer_requests_total` but in `signer_rate_limited_total{class}`.
5. `/readyz` has `checks.signer_audit` and `checks.signer_token`; `checks.signer` is failing while either is.
6. The self-test compares its two signatures only for a backend that says it is deterministic, as Vault does. One that says it is not gives no secret material: the secret behind the DPoP nonces and subject digests must then come from a file.

### Vault API facts used from memory

The vendor documentation could not be fetched while this was written, and the backend has not been run against a real Vault: the tests use a fake written from these facts, so they do not show the facts are right. `scripts/live-vault-smoke.sh` (not part of CI) runs the backend against `vault server -dev`: the key listing, the `vault:v1:` signatures, the 403 for a key the policy does not cover, the pins, a mint and an exchange verified with `openssl`, an audit checkpoint and `audit verify`, and a rotation with pins and reloads. A Vault binary was downloaded once for this change, but running it was not permitted in the environment it was written in, so the script has not been run; until it has, everything below is from memory and should be checked against the Vault documentation for the Transit secrets engine and its HTTP API before this ADR is accepted. Where a fact is doubtful, the code is written to fail closed and say what to check:

1. `GET /v1/<mount>/keys/<name>` returns `{"data": {"type": "ed25519", "derived": false, "latest_version": <n>, "min_available_version": <n>, "keys": {"1": {"public_key": "<base64>", "creation_time": "...", "name": "ed25519"}, ...}, ...}}`. For asymmetric keys each `keys` entry is an object whose `public_key` is the standard base64 of the 32 raw Ed25519 bytes (for symmetric keys the entries are Unix times). `derived: true` keys sign under a per-request `context`.
2. `POST /v1/<mount>/sign/<name>` takes `{"input": "<standard base64 of the message>", "key_version": <n>}` (and optionally `hash_algorithm`, `prehashed`, `signature_algorithm`, `marshaling_algorithm`, `context`, none of which attenuo sends). It returns `{"data": {"signature": "vault:v<n>:<standard base64>", "key_version": <n>}}`; the `key_version` member may be missing on older versions, so attenuo reads only `signature`.
3. For an `ed25519` key the signature is pure Ed25519 (RFC 8032) over the raw input: 64 bytes, deterministic, `hash_algorithm` and `prehashed` ignored. Newer Vault versions may have added Ed25519ph or Ed25519ctx options that must be asked for explicitly; attenuo asks for neither, and the self-test would catch a variant.
4. Requests carry the token in `X-Vault-Token` and the namespace in `X-Vault-Namespace`. Errors are JSON `{"errors": ["..."]}`: `403 permission denied` for a bad, expired or under-privileged token, `404` for an unknown path, `429` when rate limited, `500`/`503` (sealed or standby problems) for server faults.
5. A key is created with `vault write -f <mount>/keys/<name> type=ed25519` (not exportable unless asked), rotated with `vault write -f <mount>/keys/<name>/rotate`, and old versions removed with `vault write <mount>/keys/<name>/trim min_available_version=<n>` (which probably needs `min_decryption_version` raised first through `<mount>/keys/<name>/config`).
6. The policy that signs is `path "<mount>/sign/<name>" { capabilities = ["update"] }` with `path "<mount>/keys/<name>" { capabilities = ["read"] }`.
7. Vault answers `403` (not `401` or `404`) for a path the token's policy does not cover, which includes a mount or key that does not exist; the error names the token, its policy, the mount and the key together. A `404` gets its own hint, in case it is sent.
8. A standby node may answer a request with `307` and a `Location` of the active node. attenuo follows no redirect and reports the address.
9. Raising a key's `min_decryption_version` may drop the versions below it from the key listing, so they leave the JWKS at the next reload: a pinned `kid` that is not listed is a warning, a `key_version` that is not listed is a refusal with that reason, and the audit-key checks refuse to drop a version that signed the log. A `key_version` below `min_encryption_version` is refused by Vault with a `400`, whose hint names that cause.
10. Vault Agent's file sink may default to a mode that lets the group read the token (0640); attenuo requires 0600 and the same user, which the guide says to set (`mode = 0600`).
11. A Vault Agent or Vault Proxy listener with `require_request_header` refuses requests without `X-Vault-Request: true`; attenuo always sends it.
12. Vault Agent auto-auth logs in (Kubernetes, AppRole and others), renews the token and writes it to a sink file. Vault audit devices record each request and hash sensitive request and response values with HMAC-SHA256 by default, except keys listed in a mount's `audit_non_hmac_request_keys` and `audit_non_hmac_response_keys`.

The cloud facts in the table above (Ed25519 in GCP and AWS KMS, the AWS 4096-byte RAW limit, Azure's key types) are from memory too and were not verified.
