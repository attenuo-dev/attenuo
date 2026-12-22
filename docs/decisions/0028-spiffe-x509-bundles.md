---
status: accepted
date: 2026-12-22
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0028. The CAs of `tls_client_auth` from a SPIFFE bundle endpoint: opt in per entry, the trust domain from the SPIFFE ID, the last good bundle until a maximum age

## Context and Problem Statement

ADR-0020 lets an `[[agents]]` or `[[peps]]` entry trust the CAs of a file (`tls_client_ca_pem_path`) and one name, such as a SPIFFE ID. SPIRE issues X.509-SVIDs from CAs that it rotates on its own schedule, and it publishes the current roots in its trust bundle, at its bundle endpoint. With a file, every rotation needs someone to copy the new roots into the file and run `attenuo admin agent reload`. A missed rotation locks the agents out, and a root that SPIRE dropped stays trusted until someone removes it.

`[[actor_trust]]` already fetches the same bundle for its `jwt-svid` keys. Can an entry take its client CAs from the `x509-svid` keys of that bundle, refreshed with no reload, without making the certificate check weaker or the server easier to push around?

## Decision Drivers

- The check of ADR-0020 stays the one check: the same chain rules, the same name rules, the same one answer (SR-110).
- A root of one trust domain must never authenticate an ID of another.
- Fail closed: a bundle the server cannot read fully is not used, and no bundle means no one is authenticated.
- An unauthenticated caller must not be able to make the server fetch, or log, without bound.
- No change for a deployment that does not use it: same config, same answers, same audit digests. No database migration, no new dependency, no new HTTP error code.

## Considered Options

- A bundle URL per entry, `tls_client_spiffe_bundle_url`, next to `tls_client_auth_san_uri`.
- Reuse `[[actor_trust]]`: an entry names a trust domain, and its roots come from that `[[actor_trust]]` entry's `spiffe_bundle_url`.
- A new section of trust domains (`[[spiffe_trust_domains]]` with a URL each), named by the entries.
- Keep the CA file, and document a sidecar that writes the bundle to the file and calls the reload.

## Decision Outcome

Chosen option: the first, a URL per entry.

It is the smallest change to the config that people already write for ADR-0020: the CA file key is swapped for a URL key, and the SAN key stays. It needs no new section and no link between sections. It does not tie client authentication to `[[actor_trust]]`, which is about actor tokens, has its own TTL setting, and is read at start only. Several entries naming one URL share one fetch, so a section of trust domains would only save typing the URL.

### Config

```toml
[[agents]]
id = "coder"
tls_client_spiffe_bundle_url = "https://spire-server.example.org:8443"
tls_client_spiffe_bundle_ca_pem_path = "/etc/attenuo/spire-bundle-ca.pem"   # optional
tls_client_auth_san_uri = "spiffe://example.org/ns/agents/sa/coder"
```

The rules, checked at start and on an agents reload, with a message that names the entry:

- `tls_client_auth_san_uri` is required and must be a SPIFFE ID. Its trust domain is the bundle's trust domain. There is no separate trust domain key, so the two cannot be written differently.
- Not with `tls_client_ca_pem_path`, `tls_client_cert_sha256`, `tls_client_cert_from_jwks`, `tls_client_auth_san_dns`, or the `tls_client_crl_*` keys: an entry checks certificates one way. `tls_client_spiffe_bundle_ca_pem_path` needs the URL.
- It needs `[server.tls] client_certificates = "optional"` or `[server.forwarded_client_cert]`, as every certificate setting does.
- The URL follows the fetch rules of `jwks_url`. Entries of both lists that name one URL (compared after normalisation) share one source. They must agree on the trust domain and on the endpoint CA file. An `[[actor_trust]]` entry with the same `spiffe_bundle_url` must be for the same trust domain. A bundle endpoint serves one trust domain's bundle, so one URL for two trust domains is a mistake, and it would let one root vouch for IDs of both.
- The name rules of ADR-0020 apply across both kinds of entry: the same SPIFFE ID on two entries of one list is refused, and a certificate that carries the name of another entry of the list is refused.

### The SPIFFE rules that are enforced

From the SPIFFE Trust Domain and Bundle specification (§4, the bundle as a JWK Set):

- The bundle is a JSON object with a `keys` array. `spiffe_sequence` and `spiffe_refresh_hint`, when present, are non-negative integers.
- Only keys with `use` = `x509-svid` are read. Keys of another `use`, or with none, are skipped, as the specification says a consumer may ignore keys it does not understand. `jwt-svid` keys are for `[[actor_trust]]`.
- An `x509-svid` key's `x5c` holds exactly one certificate (§4.2.1), in standard base64 DER that parses. The certificate is the root. The JWK's own key members (`kty`, `crv`, `x`, `y`, `n`, `e`) are not read or compared.
- A bundle with a lower `spiffe_sequence` than the bundle in force, or with none when the bundle in force has one, is refused while the bundle in force may still be used, so an old copy cannot bring back a removed root. Once the bundle in force is past the maximum age (below) it gives no trust, so its sequence is no floor any more and a good bundle with any sequence is accepted. That is the way back when a bundle endpoint is rebuilt and its sequence starts again: at most an hour after the last good fetch (or at once after a restart, which keeps no bundle). A reload carries the bundle and so the same rule; it does not reset the floor. The warn line of such a refusal says this and when the floor ends.
- An equal `spiffe_sequence` with other roots is accepted. The specification does not say a publisher must raise it for every change, and some do not; refusing would keep a rotation out until the maximum age.
- `spiffe_refresh_hint` sets the refresh time, within bounds (below).

From the X509-SVID specification, by the ADR-0020 check:

- The leaf carries exactly one URI SAN, a valid SPIFFE ID, equal byte for byte to the entry's. A SPIFFE ID's trust domain is lowercase, with no port, user info, query or fragment.
- The leaf is not a CA (`CA:TRUE` is refused). Every signing certificate is a CA. The chain is checked by rustls-webpki for client use, with the dates of the leaf and of every intermediate, path lengths and name constraints. rustls-webpki does not check the dates of a trust anchor, as for a CA file; so attenuo checks each root's dates itself at every request: a certificate is checked against the roots of the bundle in force that are within their dates at the request's time. A root that expires while the bundle is in force stops being trusted the second after its `notAfter`, whatever the age of the bundle, and an answer cached for a connection before that is not used after it (a change of the set of roots in date makes new trust anchors). There is no clock allowance on a root's dates, as there is none on the client certificate's own dates, which rustls-webpki checks exactly. With no root within its dates the entry authenticates no one (debug reason `spiffe_bundle_roots_expired`).
- `clientAuth` in the extended key usage when the leaf has that extension.

Also enforced, beyond the specification: every root must be a CA certificate (`basicConstraints` `CA:TRUE`) that rustls-webpki takes as a trust anchor; every root's dates must be readable, and a bundle none of whose roots is within its dates at the fetch is refused (the bundle in force stays; the info line `SPIFFE bundle fetched` gives `roots` and `roots_in_date`); at most 64 keys, at most 16 distinct roots including those outside their dates (a size bound on the input; a root listed twice counts once), at most 256 KiB, at most 16 KiB per certificate.

Not enforced: the leaf's `keyUsage` (`digitalSignature` required, `keyCertSign` and `cRLSign` forbidden), as in ADR-0020; a URI SAN on the signing certificates; the SPIFFE ID rules for the path beyond what ADR-0020 checks.

### Fetch, refresh and failure

Nothing is fetched at start. The first request that needs a source fetches it; until a fetch succeeds its entries authenticate no one. One fetch at a time per source, in a task of its own, so a caller that goes away does not stop it. Requests that need the fetch wait for it, at most one fetch each.

| Bound | Value | Why |
| --- | --- | --- |
| Refresh time | `spiffe_refresh_hint`, kept between 30 and 300 seconds; 300 without a hint | 300 is SPIRE's default hint and the `jwks_ttl_seconds` default. 30 stops a hint of 0 from making a fetch per request. A removed root stops working within this time, while the endpoint answers. |
| Unknown-issuer refetch | at most once per 30 seconds per source | The allowance of an unknown `kid` (ADR-0017) and of ADR-0026. Lets a new root work at once in the common case. The issuer is unknown when no root has the certificate's (or a sent intermediate's) issuer name as its subject, or, where the certificate has an authority key identifier and the root a subject key identifier, none matches on both: so a new root with the subject name of the old one still makes the refetch. This decides only whether to refetch, never whether to accept. |
| Backoff after a failure | 5 seconds, doubled after each failure in a row, at most 60 | 5 is the key cache's backoff; doubling keeps a dead endpoint from being hit every 5 seconds for hours. |
| Maximum age | 3600 seconds after the last good fetch | The SPIFFE specification asks consumers to keep the last bundle when the endpoint fails. Without an end, a removed root would be trusted for ever while the endpoint is down. An hour covers a short outage of SPIRE, and SPIRE's X.509-SVIDs live an hour by default. |
| One fetch | 5 seconds, 256 KiB, no redirects | The `jwks_url` rules. |

A failed fetch, a bundle that breaks a rule, and an older sequence all keep the bundle in force: the bundle is refused whole, never in part. A fetch that returns the same roots keeps the same root set object, so answers cached for them stay valid, and it resets the maximum age.

An unauthenticated caller cannot push the fetches past these bounds. A certificate without the entry's SPIFFE ID is refused before any fetch (`san_mismatch`). One with it, within its dates and of an issuer the bundle does not hold, makes the one refetch per 30 seconds. The lookup is bounded per request as in ADR-0026 (at most 2 per request; an AuthZEN request looks up each such PEP at most once, never next to a `pep_secret`). A failed fetch logs one warn line; an unknown-issuer refetch logs one info line. So the fetches, and the log lines, are bounded by the time, not by the requests.

### The check per request

On the async side, before the check, the route asks the entry's source for a bundle that may be used now, fetching it first when the rules say so. The check then builds the ADR-0020 check with the bundle's roots as the CAs and the entry's SPIFFE ID as the name, and runs it. The same code, so the same rules, timing and one answer. Every refusal is 401 `invalid_client` / `client_authentication_failed`. New debug log reasons: `spiffe_bundle_unavailable` (never fetched), `spiffe_bundle_expired` (past the maximum age), `spiffe_trust_domain_mismatch` (the certificate's one URI SAN is a SPIFFE ID of another trust domain; the name check refuses it first, so this is a second guard) and `spiffe_bundle_not_fetched` (a caller that skipped the lookup; it should not happen). No new HTTP error code.

### Interactions

- **CRLs.** Refused with the bundle keys. A SPIFFE bundle has no CRLs, and SPIRE does not publish any. X.509-SVIDs are short-lived, and removing a root from the bundle stops it within the refresh time.
- **Certificate-bound tokens.** As for a CA file: a token is bound to the SVID (`cnf.x5t#S256`) and expires no later than its `notAfter`. A token is not checked against the bundle again, so a root that leaves the bundle does not end a token already bound to an SVID it issued. The ADR-0024 re-check of bound tokens applies only to entries with CRL files, which these entries cannot have.
- **ID-JAG.** An ID-JAG with `cnf.x5t#S256` (ADR-0025) is accepted when the agent authenticated with that SVID, as with any certificate.
- **The forwarding listener.** A certificate from a trusted proxy (ADR-0021) is checked the same way. Its shared answer cache, like the per-connection cache, is keyed by the root set object and the name.
- **The answer cache.** A cached answer is for one root set object. A fetch with new roots makes a new object, so every cached answer for the old roots stops counting, on open connections too. A fetch with the same roots keeps the object, so the cache keeps working.
- **Reload.** An agents reload builds new entries. A new source whose URL, trust domain and endpoint CA file content are those of a source in force takes over its state: the bundle, its fetch time (so the maximum age keeps counting), the refresh time, the cooldown and the backoff. So a reload makes no fetch and does not extend the life of an old bundle. A changed URL is fetched on next use.
- **List digest.** An entry with the URL gets one more member: `tls_client_spiffe_bundle_url`, the endpoint CA path and its SHA-256, and the SPIFFE ID. A change of any of them is a change of the entry. A change of the bundle's roots is not, since it is not config. Entries without the URL keep their digest.
- **Audit.** The `client_cert` member of such a record gets `"spiffe_bundle": {"roots_sha256": ..., "sequence": ...}` in the digested arguments: the SHA-256 of the roots (each root's length in 8 bytes, big-endian, then its DER, in sorted order) and the bundle's `spiffe_sequence` (left out when it has none). A record so says which roots were trusted. The info log line `SPIFFE bundle fetched` gives the same value when the roots change. Other records digest as before; no `SCHEMA_VERSION` change.
- **Metrics.** `spiffe_bundle_fetches_total{result}` with `ok`, `unavailable`, `refused`; `spiffe_bundle_age_seconds` (the oldest bundle in force); `spiffe_bundles_unusable` (the sources, one per URL, of the lists in force with no bundle that may be used now, never-fetched ones included). Fixed label sets.

### The bundle endpoint's TLS

With `tls_client_spiffe_bundle_ca_pem_path`, the endpoint's certificate is checked against the CA certificates of that file only, not against the built-in web PKI roots. The bundle it serves is the set of trust roots, so once the operator names the endpoint's CA no public CA should be able to vouch for it. This is unlike `jwks_url`, whose `ca_pem_path` adds to the web PKI roots. Without the file, the built-in web PKI roots are used, and then any web PKI CA that issues a certificate for the endpoint's host vouches for the trust roots. That is SPIRE's `https_web` profile, with ACME or `serving_cert_file`. SPIRE's `https_spiffe` profile is not supported: there the endpoint presents an X.509-SVID with a configured SPIFFE ID, checked against a bundle the consumer already holds (first from configuration, later from its own last fetch). Supporting it is a bigger decision, left open (see More Information).

### Consequences

- Good, because a SPIRE CA rotation needs no change and no reload: a new root works on its first SVID in the common case, and a removed one stops within 300 seconds while SPIRE answers.
- Good, because there is still one certificate check, so ADR-0020's rules, answers and timing hold here too.
- Good, because the trust domain comes from the SPIFFE ID, and one URL serves one trust domain, so a root of one trust domain cannot vouch for an ID of another.
- Good, because the audit record names the roots that were trusted.
- Bad, because whoever controls the bundle endpoint, or the TLS path to it, controls every identity of the trust domain for these entries. That was already true of whoever could write the CA file.
- Bad, because an outage of the bundle endpoint longer than an hour locks out the entries that use it, and an endpoint that is down before the first fetch locks them out at once. This is the fail-closed choice.
- Bad, because an SVID of a new root that the cached bundle does not hold can be refused for a while: up to 30 seconds when the refetch allowance was just used (an unauthenticated caller can use it); up to 60 seconds after a failed fetch, because of the backoff; and up to 300 seconds, the refresh time, when no refetch is made (the issuer looks known: no key identifiers and the same subject name as an old root). Publishing a new root at least 300 seconds before it signs, as SPIRE does, avoids this.
- Bad, because a token bound to an SVID outlives the removal of its root from the bundle, until it expires.

### Confirmation

- `crates/attenuo-server/tests/spiffe_bundle.rs`, through `attenuo_server::run` with the native TLS listener, the forwarding listener, an HTTPS bundle endpoint and a manual clock: an SVID accepted at hop 0 and at an exchange, from the handshake and from the proxy, with the record digest; one fetch for entries that share a URL; every refusal is the one answer and writes no record (another trust domain, another ID, two URI SANs, another bundle's root, a root of one trust domain for an ID of another, a self-signed certificate); a bundle refused whole, before and after a good fetch (a non-CA root, two certificates in `x5c`, no `x509-svid` key, not an object, oversized, an older sequence); the endpoint down before the first fetch (backoff) and after (the last good bundle until 3600 seconds, then refused); a root rotation with no reload, on an open connection too; the fetch bounds under hostile certificates on both listeners; certificate-bound tokens; an agents reload on an open connection; a PEP; the metrics; start refusals.
- Unit tests in `client_spiffe` (the parser; roots trusted only within their dates, with new trust anchors when that set changes; a bundle with no root in date refused; the fetch, keep and drop rules with a manual clock; the sequence floor, its end at the maximum age, also after a reload, and its hold over a clock set back; the cooldown, also for a request that read the clock earlier; single flight; the hint bounds; reload inheritance; the issuer test by name and key identifier; a chunked answer over the size limit; and the endpoint CA file as the only trust for the endpoint) and in `clientauth` (the config rules, the list digest, the check, reload, a root that expires while an answer is cached).
- The endpoint CA file test runs real TLS sockets. A test CA stands in for a public CA: it is added to the builder every key-fetch client starts from, where the built-in web PKI roots are. Without the file, an endpoint with a certificate from that CA is accepted. With the file, it is refused and the operator CA's endpoint is accepted, because the file's client replaces that builder's TLS configuration with one whose root store holds the file's CAs alone. That the real built-in roots are left out follows from the same replacement; no test can use a public CA.
- The fuzz target `client_spiffe_bundle`.
- `scripts/live-spire-x509-smoke.sh`, run against SPIRE 1.16.0: the real bundle and SVIDs, both entries after one fetch, the refusals, and an X.509 authority rotation picked up with one refetch and no reload.

## Pros and Cons of the Options

### A URL per entry

- Good, because it mirrors ADR-0020's config and needs no new section.
- Bad, because the URL is repeated on each entry that uses it.

### Reuse `[[actor_trust]]`

- Good, because the URL is written once.
- Bad, because it ties client certificates to actor-token settings (its TTL, its start-only reading), and an entry would name a section by trust domain, a second link to keep right.

### A section of trust domains

- Good, because the URL and endpoint CA are written once per trust domain.
- Bad, because it is one more section and one more link, for a saving the shared source already gives.

### Keep the CA file, with a sidecar

- Good, because there is nothing new in the server.
- Bad, because every deployment must build and run the sidecar, and a missed rotation locks agents out.

## More Information

Not done here:

- The `https_spiffe` endpoint profile. Options: (a) an endpoint SPIFFE ID and a bootstrap bundle file per URL, then trust the last fetched bundle for the next fetch; (b) an endpoint SPIFFE ID checked against the bundle of another source; (c) stay with `https_web` only. (a) is what the specification describes, but it adds state that must survive restarts, or a bootstrap file that goes stale. This ADR does (c).
  - Amended 2026-11-29: [ADR-0034](0034-https-spiffe-bundle-endpoint.md) (proposed) takes option (a), with a state file for the last fetched bundle, as an opt-in `tls_client_spiffe_bundle_profile = "https_spiffe"`. `https_web` stays the default and is unchanged. The text above describes this ADR as it was decided.
- CRLs and OCSP for these entries; a re-check of bound tokens against the bundle; the leaf's `keyUsage`.
- SPIFFE federation as a feature. An entry can name the bundle endpoint of any trust domain, so an entry for a federated trust domain works, but attenuo does not read SPIRE's federation relationships.
- A fetch at start. The first request pays for it, and `spiffe_bundles_unusable` counts sources not fetched yet.

Related: ADR-0017 (key URLs and their fetch rules), ADR-0020 (the CA check this extends), ADR-0021 (forwarded certificates), ADR-0022 (certificate-bound tokens), ADR-0024 (CRL files), ADR-0026 (the lookup bounds this reuses).

### Note 2026-12-22: text out of date at acceptance

`https_spiffe`, listed as not done, is ADR-0034.
