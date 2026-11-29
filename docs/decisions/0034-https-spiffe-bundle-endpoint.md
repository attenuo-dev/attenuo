---
status: proposed
date: 2026-11-29
decision-makers: []
consulted: []
informed: []
---

# ADR-0034. The `https_spiffe` bundle endpoint profile: an endpoint SPIFFE ID and a bootstrap bundle per URL, then the last fetched bundle, kept in a state file

## Context and Problem Statement

ADR-0028 lets an `[[agents]]` or `[[peps]]` entry take the CAs of `tls_client_auth` from a SPIFFE bundle endpoint (`tls_client_spiffe_bundle_url`). It supports only the SPIFFE Federation `https_web` profile: the endpoint shows a web certificate for its host, checked against the web PKI roots or against `tls_client_spiffe_bundle_ca_pem_path`. SPIRE's default profile is `https_spiffe`: the endpoint shows the SPIRE server's own X.509-SVID, and a consumer checks it against the bundle of the trust domain that it already holds. Today an operator must switch SPIRE to `https_web` and run a certificate for the endpoint (ACME, or a file and its renewal) only for attenuo.

ADR-0028 left three options open: (a) an endpoint SPIFFE ID and a bootstrap bundle file per URL, then trust the last fetched bundle for the next fetch; (b) an endpoint SPIFFE ID checked against the bundle of another source; (c) stay with `https_web` only. Which one, and how, without weakening any rule of ADR-0028?

## Decision Drivers

- No downgrade. An entry that says `https_spiffe` is never checked by the web PKI, and never with a host name check that a web CA could satisfy.
- The certificate check is the library's: rustls and rustls-webpki build and verify the path and check the handshake signature. attenuo adds only rules that refuse more.
- The rules of ADR-0028 hold unchanged: the bundle parser, the sequence floor, the maximum age, the refresh, the backoff, the unknown-issuer cooldown, the one answer, the list digest of an `https_web` entry, the audit record.
- A restart must not silently go back to an old trust. Where it can, the operator must be told what to do, in the log and in the docs.
- No new dependency, no database migration, no new HTTP error code, no new metric.
- No change for a deployment that does not use it.

## Considered Options

- (a) Per URL: an endpoint SPIFFE ID and a bootstrap bundle file; after a fetch, the bundle in force checks the next fetch, and it is kept in a state file across restarts.
- (a') As (a), with no state file: a restart starts again from the bootstrap file.
- (b) The endpoint SPIFFE ID checked against the bundle of another source (another URL, or an `[[actor_trust]]` bundle).
- (c) Stay with `https_web` only.

## Decision Outcome

Chosen option: (a), with a state file. It is what the SPIFFE Federation specification describes for `https_spiffe`, and SPIRE does the same for its own federation relationships. It needs nothing outside the source: one URL, one trust domain, one chain of trust from the bootstrap bundle to the bundle in force. The state file is what makes it safe across restarts: without it (a'), every restart after a root rotation goes back to a bootstrap bundle whose roots may have been rotated away, and then the trust domain is locked out until the operator acts. With the state file that happens only after an outage longer than the trust domain's root lifetime, or a lost state file.

(b) is for an endpoint of one trust domain that serves the bundle of another, which is SPIFFE federation proper. ADR-0028 leaves federation as a feature out of scope, and (b) brings a graph of sources that check each other, with an order of fetches and cycles to refuse. It can be added later on top of (a): it only changes which bundle checks the endpoint. (c) keeps the cost on every SPIRE operator for good.

### Config

```toml
[[agents]]
id = "coder"
tls_client_spiffe_bundle_url = "https://spire-server.example.org:8443"
tls_client_spiffe_bundle_profile = "https_spiffe"                     # default "https_web"
tls_client_spiffe_bundle_endpoint_spiffe_id = "spiffe://example.org/spire/server"
tls_client_spiffe_bundle_bootstrap_path = "/etc/attenuo/example.org.bundle.json"
tls_client_spiffe_bundle_state_path = "/var/lib/attenuo/example.org.bundle.json"
tls_client_auth_san_uri = "spiffe://example.org/ns/agents/sa/coder"
```

The profile is explicit per entry. `"https_web"` is the default and is unchanged: same keys, same checks, same list digest whether it is written or not. The rules, checked at start and on an agents reload, with a message that names the entry:

- Each of the four keys needs `tls_client_spiffe_bundle_url`.
- `"https_web"` (or no profile) refuses the three `https_spiffe` keys.
- `"https_spiffe"` needs all three, and refuses `tls_client_spiffe_bundle_ca_pem_path`: in this profile no CA file vouches for the endpoint.
- The endpoint SPIFFE ID must be a valid SPIFFE ID (the ADR-0020 rules) in the trust domain of `tls_client_auth_san_uri`. Another trust domain is option (b), refused.
- The URL must be `https://`. Plain `http://` is refused even on loopback, which `https_web` allows for local development: with no TLS there is no SVID to check.
- The bootstrap file is a SPIFFE bundle document, the format the endpoint serves (`spire-server bundle show -format spiffe`), at most 256 KiB, read by the rules of a fetched bundle. It may be a symbolic link (a Kubernetes ConfigMap is one).
- The state file's directory must exist. The state file is not the bootstrap file, and two URLs never share one. When it exists it must be valid (below).
- Entries of both lists that name one URL must have the same profile and, for `https_spiffe`, the same three settings, as they must have the same CA file today.

### The check of the endpoint

Every fetch makes a new TLS connection: TLS session resumption is off (a resumed session skips the certificate check) and no connection is kept between fetches. The custom rustls `ServerCertVerifier`:

1. At most 4 intermediates (the client-certificate bound). Of those, the ones that can help a path (`useful_intermediates`, as for client certificates).
2. The trust anchors are the roots of the bundle held that are within their dates at the server's clock (rustls-webpki does not check a trust anchor's dates, ADR-0028). None in date: refused.
3. The path: `rustls::client::verify_server_cert_signed_by_trust_anchor` with a root store of those anchors only, and the `ring` provider's algorithms. That is rustls-webpki's `verify_for_usage` with `KeyUsage::server_auth()`: every signature, the dates of the SVID and of every intermediate, `basicConstraints` (the SVID must not be a CA, every issuer must be one, path lengths), `serverAuth` in the extended key usage when the SVID has that extension (X509-SVID says an SVID should carry it), unknown critical extensions, name constraints. No web PKI root is in the store.
4. The SVID is not a CA (`CA:TRUE` refused again, as a second guard). It has `keyUsage` with `digitalSignature` and without `keyCertSign` and `cRLSign` (X509-SVID §4.3). This is stricter than ADR-0028 is for client SVIDs, which does not read `keyUsage`.
5. Exactly one URI SAN, as rustls-webpki reads them and counted in the DER as well, equal byte for byte to `tls_client_spiffe_bundle_endpoint_spiffe_id`. Other names (a DNS name, an IP address) may be there and are ignored.
6. No host name check. The SPIFFE ID is the endpoint's name in this profile.

The handshake signature is checked by `rustls::crypto::verify_tls12_signature` and `verify_tls13_signature`, with the provider's algorithms. No crypto is written here. The existing fetch limits apply: 5 seconds, 256 KiB, no redirects (a 3xx fails the fetch), `https://` only.

A refusal is a failed fetch (`spiffe_bundle_fetches_total{result="unavailable"}`), logged once at warn level, `SPIFFE bundle fetch failed`, with the reason from the verifier (for example `its SPIFFE ID "..." is not tls_client_spiffe_bundle_endpoint_spiffe_id ...`, the presented ID cut to 256 characters), new fields `profile` and `endpoint_trust`, and a hint worded for the profile. The backoff applies. No client is authenticated with any bundle while no fetch has succeeded, as before.

### The bundle held

What checks the endpoint is "the bundle held":

- At start, and when an agents reload builds a new source: the bundle of the state file when the file exists, else the bundle of the bootstrap file.
- A bundle that a fetch puts in force becomes the bundle held at once. A fetch puts a bundle in force only by the rules of ADR-0028: parsed strictly, at least one root in date, and not an older `spiffe_sequence` while the bundle in force may still be used. So a bundle refused by the sequence floor does not change the bundle held either. The new bundle is fetched over a connection checked with the old one, and the next fetch is checked with the new one.
- An agents reload that keeps the source (same URL, trust domain, endpoint SPIFFE ID, bootstrap file content and state path) keeps the bundle in force and so the bundle held.
- The maximum age (3600 seconds) is about clients: past it, the bundle authenticates no client. It still checks the endpoint, since the specification asks a consumer to keep using the last bundle when it cannot fetch a new one, and nothing better is held. Its roots still count only within their dates.
- The bootstrap and state bundles check the endpoint only. They never authenticate a client: after a start the first request still waits for a fetch (ADR-0028), and the sequence floor starts empty, as it does today. Using the state file for clients would bring back a bundle of unknown age into client trust; using its sequence as a floor would make a rebuilt endpoint wait for an hour after every restart. Neither is needed for the endpoint check.

A fetched bundle that does not hold the root of the endpoint's own SVID (the endpoint locks itself out) is accepted, as the specification allows: the bundle is about the trust domain, not about the endpoint. The next fetch then fails until the endpoint shows an SVID from a root of the new bundle. SPIRE publishes a new root before it signs with it, so a normal rotation does not do this. This is noted in the docs, not refused.

### The state file

Kept in a file, not in the database: the database holds the audit log and leases, and a migration for one small document per URL is not worth it. A file is also what the operator sees, backs up and removes.

- **Content.** JSON: `{"attenuo_spiffe_bundle_state": 1, "bundle_url": <normalised URL>, "trust_domain": ..., "endpoint_spiffe_id": ..., "fetched_at": <Unix seconds>, "bundle": <a SPIFFE bundle: one x509-svid key per root, the root alone in x5c, and spiffe_sequence>}`. The bundle is written again from the roots in force, not copied from the answer, so it holds nothing attenuo did not read.
- **Written** after a fetch that put in force a bundle whose roots or sequence differ from what the file holds: a new file of mode 0600 in the same directory (a unique name), written, flushed, renamed over the state file, and the directory flushed. One writer at a time per source; the writer writes the bundle in force when it runs, so a later fetch is never overwritten by an earlier one. The write runs in a blocking task after the fetch has answered its callers. A failure is logged at warn level and changes nothing else.
- **Read** at start and on a reload that builds a new source, as data an attacker may have changed (it was authenticated when fetched, but only the file system vouches for it since): a regular file, not a symbolic link, at most 320 KiB; on Unix owned by the server's user and not writable by group or others; exactly the members above, version 1; the URL, trust domain and endpoint SPIFFE ID of the entry; a bundle that passes the parser and whose roots are trust anchors. A file that breaks any rule refuses the start or the reload, with a message that says to remove it. It is not silently ignored: going back to the bootstrap file is a change of trust that the operator should choose.
- A file with no root in its dates is valid but useless: the server warns at start that no fetch can succeed, with what to do.

### Failure modes

| What | What happens | What the operator does |
| --- | --- | --- |
| First start, the bootstrap bundle is current | The first fetch is checked against it, then the state file takes over. | Nothing. |
| Restart after rotations | The state file's bundle checks the endpoint. The bootstrap file is stale and not read for trust. | Nothing. Keep the state directory on storage that survives a restart. |
| The bootstrap bundle is stale at first start (the trust domain rotated since it was copied) | Every fetch fails TLS (`does not chain to a root of the bundle held`). No client is authenticated. | Copy the current bundle again (`spire-server bundle show -format spiffe`) into the bootstrap file and reload. |
| attenuo was down longer than the trust domain's root lifetime, so every root of the state file was rotated away | As above, with `endpoint_trust = "state file"` in the warn line. | Copy the current bundle into the bootstrap file, remove the state file, and reload or restart. A reload reads the state file again if it is still there. |
| The state file was lost or removed, and the bootstrap file is old | As the stale bootstrap. | As the stale bootstrap. |
| The state file is corrupt, of another URL, or has loose permissions | The start or the reload is refused, naming the file. | Remove it (the bootstrap bundle is then held) or fix its owner and mode. |
| The state file cannot be written (full disk, read-only directory) | Warn line `SPIFFE bundle could not be written to the state file`; the bundle stays in force. | Fix the directory. Until then a restart starts from an older state file or the bootstrap file. |
| The endpoint shows an SVID with another SPIFFE ID, from another trust domain, a web certificate, an expired SVID, a CA certificate, two URI SANs | The fetch fails, with the reason in the warn line. The last good bundle stays in force for clients, within its maximum age. | Fix the endpoint or `tls_client_spiffe_bundle_endpoint_spiffe_id`. |

The recovery always goes through a bundle that the operator gets over a channel they trust, never through a weaker TLS check.

### Interactions

- **Reload.** A source is kept by a reload only when its URL, trust domain, endpoint SPIFFE ID, bootstrap file content and state path are the same. A new bootstrap content builds a new source, which reads the state file (if any) and otherwise the new bootstrap file.
- **List digest.** An `https_spiffe` entry's member gets `tls_client_spiffe_bundle_profile`, the endpoint SPIFFE ID, the bootstrap path and the SHA-256 of its bytes, and the state path. An `https_web` entry, with or without the profile written, keeps the digest it had.
- **Audit.** Unchanged: `client_cert.spiffe_bundle` names the roots that authenticated the client.
- **`[[actor_trust]]`.** Unchanged: it fetches its JWT-SVID keys with the web PKI. A URL used by both with `https_spiffe` on the entry is not refused, but the `[[actor_trust]]` fetch will fail against an `https_spiffe` endpoint. Adding the profile to `[[actor_trust]]` is left open.
- **Metrics and codes.** No new metric, label, HTTP error code or debug reason of client authentication. The warn line has two new fields.

### Consequences

- Good, because SPIRE's default endpoint profile works with no certificate to manage for the endpoint, and no web PKI CA can vouch for the trust roots.
- Good, because the trust only moves forward: each new bundle is fetched over a connection the previous one vouched for, under the same sequence rule.
- Good, because a restart keeps the trust it had, and a stale bootstrap file stops mattering once a fetch succeeded.
- Good, because the certificate and signature checks are rustls's.
- Bad, because there is now server state outside the database that is trust: whoever can write the state directory chooses the endpoint's trust, and so, at the next fetch, the client CAs of the trust domain. That is the same power as writing a CA file or the bootstrap file, but the directory must be writable by the server.
- Bad, because a long outage or a lost state file locks out the trust domain until the operator copies a current bundle. This is the price of not falling back to a weaker check.
- Bad, because a root that leaves the trust domain's bundle keeps vouching for the endpoint until a fetch succeeds, even past the maximum age.
- Neutral, because federation (option b) and the profile on `[[actor_trust]]` are left for later.

### Confirmation

- `crates/attenuo-server/src/client_spiffe_endpoint.rs` unit tests, over real TLS sockets on 127.0.0.1 with every certificate made at test time: a good SVID accepted (also over TLS 1.2), its bundle held and written with mode 0600 and no temporary file left; refused: another SPIFFE ID, an SVID of another trust domain, an SVID of a CA the bundle does not hold, a web certificate for the host from a stand-in web PKI CA (also added where the built-in roots are), a web certificate from the bundle's own root, an expired SVID, a CA certificate as the leaf, two URI SANs (also twice the same), only `clientAuth`, no `keyUsage`, no `digitalSignature`, `cRLSign`; other names next to the one URI SAN accepted; the intermediates bound and an intermediate used; no root in date; a rotation (the new bundle fetched over a connection checked with the old one, the next fetch checked with the new one, a new handshake per fetch), an older sequence refused and the bundle held kept, a bundle that locks the endpoint out, the bundle held past the maximum age; a restart from the state file, the stale bootstrap without it, and the recovery; a reload that keeps the trust; the state file read as untrusted data (not JSON, not an object, another URL, trust domain or endpoint ID, an extra member, another version, a non-CA root, oversized, group or world writable, a symbolic link) and a bad bootstrap file; the source rules (shared URL settings, a shared state file, the state file as the bootstrap file, a missing directory, plain `http://`).
- `crates/attenuo-server/src/clientauth.rs` unit tests: the config rules, the list digest (an `https_web` entry keeps its digest, written or not), a change of the bootstrap content.
- `crates/attenuo-server/tests/spiffe_bundle.rs`, through the server with the native and forwarding listeners: an endpoint showing a SPIRE-style server SVID, agents authenticated, one fetch for the shared URL, the state file written, a rotation with no reload; an endpoint with another SPIFFE ID (the one answer, `unavailable` fetches, no state file); the start refusals. The `https_web` tests run unchanged.
- Not run against a live SPIRE server: `scripts/live-spire-x509-smoke.sh` still uses `https_web`.

## Pros and Cons of the Options

### (a) Endpoint SPIFFE ID and bootstrap bundle, with a state file

- Good, because it is the specification's model and SPIRE's.
- Good, because a restart keeps the trust.
- Bad, because it adds a file the server writes and must protect.

### (a') Without a state file

- Good, because the server writes nothing.
- Bad, because every restart after a rotation goes back to a stale bootstrap file, and a restart is when an operator is least ready to copy a bundle by hand.

### (b) The bundle of another source

- Good, because it supports an endpoint of another trust domain (federation).
- Bad, because sources then depend on each other, with an order and cycles, and the other source still needs its own bootstrap.

### (c) `https_web` only

- Good, because nothing changes.
- Bad, because every SPIRE operator must change SPIRE's default and run a certificate for the endpoint.

## More Information

The network was not reachable while this was written, so the specifications were not read again. What was used, from memory of the SPIFFE Federation and X509-SVID specifications and of SPIRE:

- SPIFFE Federation: a bundle endpoint serves the trust domain's bundle over HTTPS as a JWK Set. Two endpoint profiles: `https_web` (web PKI, with the host name checked) and `https_spiffe` (the endpoint presents an X.509-SVID; the consumer is configured with the endpoint's SPIFFE ID and the bundle of the endpoint's trust domain, checks the SVID against it and the SPIFFE ID, and does not check the host name; after the first fetch it uses the latest bundle of that trust domain). The endpoint's trust domain may differ from the trust domain of the bundle it serves (option b). A consumer keeps the last bundle when a fetch fails, and refreshes it by `spiffe_refresh_hint`. If the consumer's bundle goes stale (its roots rotated away), it must get the bundle again out of band.
- X509-SVID: exactly one URI SAN, the SPIFFE ID (§2); a leaf has `cA` false (§4.1) and `keyUsage` with `digitalSignature`, may have `keyEncipherment` and `keyAgreement`, and must not have `keyCertSign` or `cRLSign` (§4.3); an SVID should carry `serverAuth` and `clientAuth` in the extended key usage (§4.4); a signing certificate has `cA` true and `keyCertSign`; validation is RFC 5280 path validation against the bundle of the trust domain (§5).
- SPIRE: the server's SPIFFE ID is `spiffe://<trust domain>/spire/server`; `https_spiffe` is the default bundle endpoint profile; `spire-server bundle show -format spiffe` prints the bundle as a JWK Set; the default CA lifetime (`ca_ttl`) is 24 hours.

These should be checked against the published texts before the status moves to accepted.

Not done here: option (b); the profile for `[[actor_trust]]`; a metric for state file writes; a fetch at start.

Related: ADR-0028 (the bundle source this extends), ADR-0020 (the SPIFFE ID rules), ADR-0017 (the fetch rules).
