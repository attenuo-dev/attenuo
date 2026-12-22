---
status: accepted
date: 2026-12-22
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0026. Self-signed TLS client certificates registered as `x5c` in a client's JWK Set: opt in per entry, the first certificate of a key, the pinned-certificate checks

## Context and Problem Statement

ADR-0019 lets an agent or a PEP authenticate with a self-signed TLS client certificate pinned by its SHA-256 thumbprint (`tls_client_cert_sha256`). To rotate, the operator edits the config and reloads. ADR-0017 lets a client publish its signing keys at `jwks_url` and rotate them itself, with no change on the server.

RFC 8705 §2.2.2 lets a client register its self-signed certificate in its JWK Set instead: the certificate is the first one of the `x5c` member of a key. A client that already publishes a JWK Set can then rotate its certificate the same way it rotates its keys. ADR-0019 listed "`x5c` in JWK Sets" as not done.

When does an `x5c` count, how strictly is it read, and how does it fit with the other certificate features: forwarded certificates, certificate-bound tokens, ID-JAG binding, rate limits, reloads, audit and CRLs?

## Decision Drivers

- Nothing new is trusted by accident. Many JWK Sets already carry `x5c` (SPIRE's bundle does, and so do sets made by tools that add the chain by default). Such a set must not start to authenticate TLS clients because the server learned to read `x5c`.
- One check per request. A certificate from a key set is checked by the code that checks a pinned one, with the same rules and the same one answer (SR-110).
- Fail closed on anything the server cannot read fully.
- An anonymous caller must not be able to make the server fetch more than it does today.
- No change for a deployment that does not use it: same config, same answers, same audit digests.

## Considered Options

- A new setting per entry, `tls_client_cert_from_jwks = true`, that reads the `x5c` of the entry's own `jwks` or `jwks_url`.
- Read `x5c` of every entry with `jwks` or `jwks_url`, with no new setting.
- A separate URL for certificates (`tls_client_certs_url`), not the key set.
- Keep pinning only.

## Decision Outcome

Chosen option: the first, a setting per entry.

**Config.** `tls_client_cert_from_jwks = true` on an `[[agents]]` or `[[peps]]` entry. The rules, each checked at start and on an agents reload, with a message that names the entry:

- It needs `jwks` or `jwks_url`.
- It does not go with `tls_client_cert_sha256`, nor with `tls_client_ca_pem_path` or a SAN key: an entry checks certificates one way. CRL keys need `tls_client_ca_pem_path`, so they are refused too.
- It needs `[server.tls] client_certificates = "optional"` or `[server.forwarded_client_cert]`, as a pin does.
- With `jwks`, at least one key must have `x5c`.
- With `jwks_url`, `jwks_ttl_seconds` may be at most 86400 (one day). Removing a certificate from the set is how it is revoked, and the cached set is used until its TTL ends. A larger value refuses to start, as other out-of-range values in the config do; it is not clamped.
- Two entries of one list with the setting may not have the same `jwks_url`, compared after the URL parser normalises it (scheme and host case, default port, `.` segments, no fragment). Use one key set per entry.
- Without the setting, `x5c` is not read at all, as before.

**Reading `x5c`.** For an entry with the setting, each key's `x5c` is read strictly:

- A JSON array of 1 to 4 strings.
- Each string is standard base64 (RFC 4648 §4, with padding), as RFC 7517 §4.7 says. base64url, missing padding and whitespace are refused.
- Each decodes to at most 16 KiB of DER that parses as an X.509 v3 certificate.
- The public key of the first certificate must be the JWK's key: the same RSA modulus and exponent, the same P-256 point, or the same Ed25519 key.
- An `x5t#S256` member, if present, must be the SHA-256 of the first certificate. `x5t` and `x5u` are not read. Nothing is fetched for a key.
- Only the first certificate is used. The client must present that certificate, byte for byte.
- One certificate may register one client of a list. The same certificate on two keys of one entry, or on keys of two entries, or as a pin of another entry, refuses to start.

In an inline `jwks`, any error refuses to start or refuses the reload. The message names the entry, the key and the certificate by index, never the content. With the setting, `x5c` and `x5t#S256` are read only by these rules, so a member of the wrong type gets a fixed text too. In a fetched set, a bad `x5c` on a key the server keeps refuses the whole set, as a bad key does today (ADR-0017). A key the server skips (another `use`, another algorithm) is skipped with its `x5c`.

**The check per request.** The certificate check of ADR-0019 is reused, not copied. For an entry with the setting:

- Inline `jwks`: the certificate's SHA-256 is compared in constant time with the certificates of the entry's keys, in the same slots as pins, and then the DER bytes are compared.
- `jwks_url`: before the check, on the async side, the entry's key cache is asked for a key whose `x5c` is the certificate. Then the check reads that answer. A certificate that the config gives to another entry is refused.
- Then the same `check_usable` as for a pin: within its dates, not a CA, `clientAuth` if it has an extended key usage, signed by its own key. A certificate a CA issued is refused.
- The method is `self_signed_tls_client_auth`. Every refusal is 401 `invalid_client` / `client_authentication_failed`. The reason goes to the debug log only. New reasons: `x5c_mismatch`, `jwks_unavailable`, `jwks_not_fetched` (a caller that skipped the lookup; it should not happen), `certificate_of_another_client` and `too_many_certificate_lookups`. There is no new HTTP error code.

**Fetches.** A certificate that is not usable (expired, not yet valid, a CA certificate, one a CA issued) is refused before any lookup, so it never makes a fetch. The lookup uses the entry's existing JWKS cache. A certificate the fresh set does not hold forces one refetch, at most once per 30 seconds per entry, shared with unknown `kid`s. A failed fetch starts the 5 second backoff. So a caller with random certificates makes at most the fetches a caller with random `kid`s makes today. A lookup happens only for an id configured with `jwks_url` and the setting, and only when the request has a certificate and no other credential. Under `[token] actor_auth = "actor_token"` client credentials are refused (400 `client_auth_not_accepted`), so no lookup is made. A request with a client id and a certificate counts as a request with client credentials for `[limits] token_unauthenticated_requests_per_minute` (SR-109), as before. An AuthZEN request looks up only ids whose evaluation carries no `pep_secret`, each such entry at most once, however many `pep_id`s it names. One request makes at most 2 lookups, and a lookup the cache answers counts too. A further id is refused without one (`too_many_certificate_lookups`), so a batch that names a third such PEP is refused whole with 401. Each lookup can wait for a fetch of up to 5 seconds, so a request waits for at most 10 seconds of fetches. One certificate authenticates one client, so a request that authenticates needs one lookup.

**`private_key_jwt`.** A key with `x5c` can still sign client assertions. The setting only adds a way in. A client that wants certificates only can publish a key whose private half it does not use for signing, but the server cannot tell.

**Forwarded certificates.** A certificate from a trusted proxy (ADR-0021) is checked the same way. The record says `"source": "forwarded"`.

**Certificate-bound tokens.** With `[token] tls_client_certificate_bound_access_tokens` (ADR-0022), the token is bound to the certificate, as for a pin. When the certificate later leaves the set, it can no longer authenticate the agent at `POST /token`. A token already bound to it keeps working with that certificate until the token expires: the binding is checked against the token's `cnf.x5t#S256`, not against the set. This is the same as removing a pin and reloading. To stop such tokens at once, revoke the lease. Like every certificate-bound token, it also never outlives the certificate: its `exp` is capped at the certificate's `notAfter` (ADR-0022).

**ID-JAG.** At hop 0 an ID-JAG with `cnf.x5t#S256` (ADR-0025) is accepted when the agent authenticated with that certificate, also when the certificate came from its key set.

**Reload.** An agents reload applies on the next request, also on an open connection, as for every list. It builds new key caches (ADR-0017). The list digest of `POST /admin/agents/reload` covers the setting: an entry with it gets one more member, `{"tls_client_cert_from_jwks": true}`, and with `jwks` also `"x5c_sha256"`, the sorted SHA-256 values of its certificates. Entries without the setting keep their digest. A change of the setting, or of the certificates in an inline `jwks`, is a change of the entry.

**Audit.** The `client_cert` member of a record from such a certificate has one more member, `"x5c": "jwks"` or `"x5c": "jwks_url"`, in the digested arguments. Records of pinned and CA-issued certificates, and all other records, digest as before. No `SCHEMA_VERSION` change.

**CRLs.** CRL files never apply. They need `tls_client_ca_pem_path`, which does not go with the setting. To revoke such a certificate, remove it from the set.

### Consequences

- Good, because a client rotates its certificate by publishing a new set, with no reload, and the new certificate works within 30 seconds at most. The refetch allowance is shared with unknown `kid`s.
- Good, because a set that carries `x5c` for other reasons does not start to authenticate TLS clients.
- Good, because there is one certificate check, so the rules, answers and timing of pins hold here too.
- Bad, because whoever controls the URL controls the agent's identity, for certificates as well as for assertions.
- Bad, because a certificate removed from a fetched set still works until the cached set expires (`jwks_ttl_seconds`). A missing certificate forces a refetch; a present one does not.
- Bad, because a bound token outlives its certificate's place in the set. This is the same for pins.
- Bad, because it is a second way to register self-signed certificates, so operators must pick one per entry.

### Confirmation

- `crates/attenuo-server/tests/client_jwks_x5c.rs`, through `attenuo_server::run` with the native TLS listener and the forwarding listener: accepted from inline `jwks` and from `jwks_url`, at hop 0 and at an exchange, with the record digest; every refusal is the one answer and writes no record; a bad or missing fetched set; rotation through `jwks_url`; `private_key_jwt` with a key that has `x5c`; the fetch bounds for an anonymous caller, on both listeners and with a failing key server; a bound token whose certificate leaves the set; an ID-JAG bound to such a certificate; an agents reload on an open connection; a PEP, also in a batch, and no lookup next to a `pep_secret`; no fetch for an expired certificate; `actor_auth = "actor_token"`; startup refusals.
- Unit tests in `client_x5c` (the parser and the key match, for RSA, P-256 and Ed25519), in `clientauth` (the config rules, the TTL bound, one URL per entry, the check, the lookup and its bounds, the list digest) and in `routes::authzen` (the ids of a body that are looked up).
- The fuzz target `client_x5c`.

## Pros and Cons of the Options

### A setting per entry

- Good, because it is explicit, and nothing changes without it.
- Bad, because it is one more key to learn.

### Read `x5c` of every entry

- Good, because there is nothing to set.
- Bad, because every set that carries `x5c` today would start to authenticate TLS clients after an upgrade.

### A separate URL for certificates

- Good, because keys and certificates could be owned by different people.
- Bad, because RFC 8705 §2.2.2 uses the key set, and it is a second fetch path to secure.

### Keep pinning only

- Good, because there is nothing new to check.
- Bad, because a client cannot rotate its certificate itself.

## More Information

Not done here: `x5c` chains for `tls_client_auth` (the CA path of ADR-0020 does not read key sets); `x5u`; a certificate-only key that cannot be used for `private_key_jwt`.

Two entries whose fetched sets overlap. Two entries with the same `jwks_url` are refused at start. Two different URLs whose sets publish one certificate cannot be found: each set is only seen when it is fetched, and it can change at any time. This is not a way into another owner's entry. To authenticate as an entry, a client must complete the TLS handshake with the private key of a certificate in that entry's own set. So only whoever controls that entry's set, and holds the key, can do it. If one owner publishes the same certificate in two sets they control, that certificate can authenticate as both of their entries, which is that owner's choice.

The `x5c` reads have a fuzz target, `client_x5c`: the whole `jwks` check with and without the setting, and the `SubjectPublicKeyInfo` comparison.

Related: ADR-0017 (client keys and `jwks_url`), ADR-0019 (pinned self-signed certificates, which this extends), ADR-0021 (forwarded certificates), ADR-0022 (certificate-bound tokens), ADR-0024 (CRL files), ADR-0025 (ID-JAG bound to a certificate).

### Note 2026-12-22: text out of date at acceptance

The budget of two lookups per request is shared with the SPIFFE bundles of ADR-0028.
