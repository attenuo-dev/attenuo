# Architecture Decision Records

An ADR records one architecturally significant decision: the problem, the options that were on the table, what was chosen, and why. ADRs are short and they are never rewritten once accepted; if a decision changes, a new ADR supersedes the old one.

We use the [MADR 4](https://adr.github.io/madr/) template. Start from [`0000-adr-template.md`](0000-adr-template.md).

## When to write one

Write an ADR when a choice is hard to reverse or affects more than one crate: a dependency that becomes part of the public surface (policy engine, token format, storage), a security invariant and how it is enforced, a change to the module boundaries, a convention everyone must follow. Small, local, easily reversible choices go in the PR description instead.

Anything that changes the wire format or public API needs an RFC first (see [`../spec/README.md`](../spec/)). An RFC often produces one or more ADRs for the decisions made along the way.

## Process

1. Pick the next free number. Numbers are sequential, four digits, zero-padded. Check open PRs so two ADRs do not claim the same number; if they collide, the second one to merge renumbers.
2. Copy the template to `NNNN-short-title-with-dashes.md`. The title is a noun phrase that names the decision, for example `0003-use-cedar-for-policy-evaluation.md`.
3. Open one pull request per ADR with status `proposed`. Discussion happens on that PR. Keep implementation out of the same PR unless the ADR is trivially small and the code is the only way to evaluate it.
4. When the maintainers agree, set `status: accepted`, update `date`, and merge. If the decision is turned down, set `status: rejected` and still merge: a rejected ADR is useful history.
5. Reference the ADR number in commits and PRs that implement it (`Refs: ADR-0003`).

## Status lifecycle

```
proposed ──► accepted ──► deprecated
    │            │
    │            └──► superseded by ADR-NNNN
    └──► rejected
```

- `proposed`: open for discussion, not yet binding.
- `accepted`: binding. Code that contradicts it needs a superseding ADR.
- `rejected`: considered and declined; kept for the record.
- `deprecated`: no longer relevant (the component it concerned is gone) and nothing replaced it.
- `superseded by ADR-NNNN`: replaced by a newer decision. The new ADR links back under More Information.

Only the `status` and `date` fields and the More Information section of an accepted ADR may be edited afterwards. Everything else is frozen.

## Index

Some ADRs below are `proposed` although the code already does what they decide. [Implementation status](implementation-status.md) says which.

| ADR | Title | Status |
| --- | --- | --- |
| 0000 | ADR template | n/a |
| [0001](0001-separate-enforcement-layer.md) | Enforce delegation and per-call authorization in a separate layer | accepted |
| [0002](0002-cedar-for-policy.md) | Cedar as the policy language, with ReBAC composed from outside | accepted |
| [0003](0003-apache-2-license.md) | Apache License 2.0 | accepted |
| [0004](0004-rust-workspace-layout.md) | Rust workspace layout | accepted (amended 2026-11-06) |
| [0005](0005-policy-decision-point.md) | Policy decision point: capabilities first, then Cedar with a generated schema | accepted |
| [0006](0006-lease-based-in-flight-revocation.md) | Lease-based in-flight revocation | accepted |
| [0007](0007-actor-authentication.md) | Actor authentication: RFC 8693 `actor_token` from a workload-identity issuer, with `may_act` | accepted (amended 2026-12-23) |
| [0008](0008-admin-console.md) | Admin console: vanilla static files embedded in `attenuo-server`, on a separate opt-in listener, admin token held in page memory | accepted |
| [0009](0009-output-labelling.md) | Output labelling: the proxy labels every upstream result untrusted, taints the delegation run, and policy can require a call-bound approval for destructive tools | accepted |
| [0010](0010-run-limits.md) | Run limits: count and amount budgets declared per token hop, charged against every hop of the chain in the decision's transaction, and exposed to Cedar as context | accepted |
| [0011](0011-cedar-aware-list-filtering.md) | Cedar-aware list filtering: opt in, hide a tool only when the policy denies it for every possible call, with approval-gated tools always kept | accepted |
| [0012](0012-opentelemetry-export.md) | OpenTelemetry export: allow-listed decision spans over OTLP/HTTP, off by default, linked not adopted, joined to the signed record by decision id | accepted |
| [0013](0013-admin-api-listener.md) | Admin API listener: `/admin/*` on an opt-in listener of its own, and refused on a main listener off loopback unless the operator opts in | accepted |
| [0014](0014-request-limits.md) | Request limits: an in-flight cap and deadlines on by default, per-run and per-agent rate limits in process and off by default | accepted |
| [0015](0015-audit-retention.md) | Audit retention: archive a prefix of the log at a signed checkpoint, prune it in the server behind a signed anchor, off by default | accepted |
| [0016](0016-admin-operators.md) | Admin operators: named admin bearer tokens stored as SHA-256 digests, three fixed roles checked from one route table, and the operator recorded as the actor | accepted |
| [0017](0017-private-key-jwt.md) | Client authentication with `private_key_jwt`: public keys inline in `[[agents]]` and `[[peps]]`, `aud` fixed to the issuer identifier, and every assertion used once | accepted |
| [0018](0018-native-tls-listener.md) | Native TLS on the main listener: optional `[server.tls]`, TLS 1.3 only, read at start, no client certificates yet | accepted |
| [0019](0019-self-signed-tls-client-auth.md) | Client certificates on the ADR-0018 TLS listener: `client_certificates = "optional"`, self-signed certificates for agents and PEPs pinned by SHA-256 thumbprint, the trust decision made per request | accepted |
| [0020](0020-pki-tls-client-auth.md) | Client certificates from a CA (`tls_client_auth`): a CA file and exactly one SAN, URI (SPIFFE ID) or DNS, per entry; no subject DN, no revocation | accepted |
| [0021](0021-forwarded-client-certificates.md) | Client certificates forwarded by a trusted reverse proxy in the RFC 9440 headers: a listener of its own, a required peer allowlist, the headers refused on every other listener, the same checks as the native path | accepted |
| [0022](0022-certificate-bound-tokens.md) | Certificate-bound access tokens (RFC 8705 §3): off by default, one binding per token, bound to the certificate that authenticated at `/token`, checked on every route that takes a token, the same certificate for every child; no cross-holder delegation | accepted |
| [0023](0023-server-certificate-reload.md) | Reload the server certificate through `POST /admin/tls/reload`: the paths and TLS settings read at start, the startup checks plus the certificate's dates, new connections only; failed handshakes counted by a fixed reason | accepted |
| [0024](0024-client-certificate-crls.md) | CRL files for client certificates from a CA: read from disk at start and reload, signed by a CA the entry trusts, stale CRLs refuse by default, never an older CRL on reload, checked again for certificate-bound tokens | accepted (amended 2026-11-29) |
| [0025](0025-id-jag-certificate-binding.md) | ID-JAG bound to a TLS client certificate (`cnf.x5t#S256`): accepted at hop 0 only from an agent that authenticated with that certificate and only when the root token is bound to it; a `cnf` read strictly, one binding only | accepted |
| [0026](0026-x5c-in-client-jwks.md) | Self-signed TLS client certificates registered as `x5c` in a client's JWK Set (RFC 8705 §2.2.2): opt in per entry with `tls_client_cert_from_jwks`, `x5c` read strictly, the first certificate of a key, the pinned-certificate checks and the one answer, fetches bounded by the JWKS cache | accepted |
| [0027](0027-approval-holder-binding.md) | An approval is bound to the holder that asked for it: the DPoP key or TLS client certificate of the gated request, checked on the identical retry and on the approval token (`cnf.x5t#S256` for a certificate-bound hop) | accepted |
| [0028](0028-spiffe-x509-bundles.md) | The CAs of `tls_client_auth` from a SPIFFE bundle endpoint (`tls_client_spiffe_bundle_url`): opt in per entry, the trust domain from the entry's SPIFFE ID, one URL per trust domain, a bundle read strictly and refused whole, refreshed with no reload, the last good bundle for at most an hour, fetches bounded against anonymous callers | accepted (amended 2026-11-29) |
| [0029](0029-declined-approvals.md) | A declined approval can block asking again for the same call: opt in with `[approvals] decline_blocks_retry_seconds`, the same run, hop, call hash and exact holder, refused `approval_declined` with `blocked_until`, no new approval, no notice; the block runs out | accepted |
| [0030](0030-upstream-credentials.md) | The proxy sends an upstream's credential only for tokens that hold a capability for it: `[upstreams.credential]` with a bearer or a named header, the secret from an environment variable or a file (never inline), read once at start; tool calls only once allowed, undecided requests only for a token with a capability for that server (else `403` `capability_denied`); only to the configured URL, `https://` or loopback unless opted in, never through the environment's proxy in cleartext; never logged; answers that echo it withheld (best effort); an allowed record names the kind | accepted |
| [0031](0031-mcp-oauth-discovery.md) | OAuth discovery for MCP clients: RFC 9728 metadata per upstream and `resource_metadata` in every `401` of the proxy, RFC 8414 metadata for attenuo's own token endpoint listing only what it serves, built from configuration only, on when `public_url` and `issuer` allow it | accepted |
| [0032](0032-resource-indicators.md) | Resource indicators (RFC 8707): `resource` at `POST /token` binds a token to the MCP endpoints it names, carried in `aud` after the audience so old verifiers refuse it, only narrowed by an exchange, refused elsewhere with `401` `resource_mismatch` and the ADR-0031 challenge; `[token] resource_indicators` keeps today's behaviour by default | accepted |
| [0033](0033-refusing-twin-approvals.md) | The lease store records each hop's token binding (`cnf` thumbprint, table `lease_cnf`), and a PEP's unsigned chain cannot open an approval for a bound hop, or for a hop whose lease predates the upgrade: refused `approval_holder_required`, so a bound hop's approval has no unbound twin | accepted |
| [0034](0034-https-spiffe-bundle-endpoint.md) | The SPIFFE `https_spiffe` bundle endpoint profile (`tls_client_spiffe_bundle_profile`): the endpoint's X.509-SVID checked against the bundle held, first a bootstrap file, then the last bundle fetched under the ADR-0028 rules, kept in a state file the server writes atomically and reads as untrusted data; an exact endpoint SPIFFE ID of the same trust domain, no web PKI and no host name check, never a fallback to `https_web` | proposed |
| [0035](0035-external-signer.md) | The issuer key can be held by an external signer, Vault Transit first (`[issuer.vault]`): every token, approval token, audit checkpoint and anchor is signed by Vault and checked against the public key of a version pinned by `kid` (`expected_kids`) before use; the file key stays the default and unchanged; a missing signature fails closed (`503 signer_unavailable`) | proposed (amendment accepted 2026-11-30) |
| [0036](0036-audit-export-to-siem.md) | Audit records stream to a SIEM (`[[audit.export]]`, a generic webhook of JSON lines with an optional HMAC signature, or Splunk HEC): a follower thread per sink reads committed records by seq from a durable cursor in the database (schema version 9), syncs them before sending, moves the cursor once the receiver accepted the batch, never in the request path; at least once and in order, each record carrying its seq, hashes and the seq sent before it; a prune is refused `export_behind` until every configured sink delivered, unless `max_lag_records` lets it drop records, which are counted, recorded and sent on; HTTPS off literal loopback, no redirects, bounded answers, secrets from a variable or a file only | proposed |
| [0037](0037-postgres-and-high-availability.md) | Postgres and high availability: a second store behind the existing traits, one active node fenced by a database epoch with hot standbys, checkpoints signed after the commit, replication attested; active-active later | proposed |
| [0038](0038-single-writer-latch.md) | The audit log latches when another process writes to it: each write transaction (append batch, checkpoint signer pass, prune, prune step) compares the head with the one this server wrote last, before it writes; on a mismatch the server writes nothing more and refuses every decision that needs a record (`audit_single_writer_latched`, `/readyz` 503), and a marker in the file keeps it latched across restarts until the operator acknowledges it offline with `attenuo audit single-writer` (the next start records the acknowledgement in the log before it signs anything); its own batch whose commit had an unknown outcome is recognised by its last entry hash and does not latch | accepted |
| [0039](0039-multi-tenancy-and-console-sso.md) | Multi-tenancy and console SSO: tenants in one process and one database with a tenant id on every row (row-level security on Postgres), routes under `/t/{tenant}`, one issuer, key, policy set and audit chain per tenant with a forbid-only platform guard, tenant config in one directory per tenant; OIDC login for the console with a server session, CSRF checks and step-up; off by default, single-tenant unchanged | proposed |
| [0040](0040-customer-held-encryption-keys.md) | Customer-held encryption keys: stored content sealed with AES-256-GCM under per-process data keys wrapped by a key the customer holds (a local file first, then Vault Transit), one key per tenant; the audit chain hashed over a sealed envelope whose header is bound and hashed (entry hash v3), DEK commitments in the chain and a signer that opens what it signs; keyed tags for filters; off by default | proposed |
| [0041](0041-cloud-kms-and-hsm-signers.md) | Cloud KMS and HSM signers: AWS KMS (`[issuer.aws_kms]`) and Google Cloud KMS (`[issuer.gcp_kms]`) with Ed25519 behind the ADR-0035 signer; the KMS key signs the audit chain directly (optionally a separate audit key, published apart from the token JWKS) and certifies short-lived token keys made in memory and published in the JWKS, since AWS signs at most 4,096 bytes and quotas, latency and cost bound per-token signing; a core with priority classes, a rate limiter and per-tenant shares; workload identity credentials through one shared provider; PKCS#11 (`CKM_EDDSA`) behind a build feature on Linux; no second signature algorithm yet | proposed |
| [0042](0042-workload-authorization-grant-intake.md) | Workload Authorization Grant (WAG) at hop 0: experimental and opt-in, a `[[wag_issuers]]` entry pinned to one draft revision, the workload as the run's verified principal under a prefix, a ceiling per entry, single use and a lifetime bound stricter than the draft | proposed; first part built, experimental |
| [0043](0043-removing-a-tenants-data.md) | Removing a tenant's data: a staged removal by a platform admin (disable, wait, close and sign the tenant's chain, optional archive, shred if encryption is on, delete rows in batches) and confirmed by a second platform admin, proven by a statement signed with the platform chain's key; the name is never used again | proposed; not built |
| [0044](0044-usage-counts-per-tenant.md) | Usage counts per tenant: counted from each tenant's audit chain by a background job, kept per UTC day, closed with a record in the same chain; nothing is built until someone needs it | proposed; not built |
| [0045](0045-saml-and-scim-for-console-operators.md) | SAML and SCIM for console operators: no SAML in attenuo but a tested OIDC bridge guide; a small SCIM endpoint that can block a console account, lift a block, or end sessions when a person leaves a group, and can never give a role, one connection for the one console provider, on its own listener | proposed; built, experimental; one provider was tried with the endpoint, authentik 2026.11.1, and no commercial one |
| [0046](0046-per-user-upstream-credentials.md) | Per-user upstream credentials: the proxy calls an upstream with a token of the run's own user, first by exchanging a short statement signed by attenuo at a broker the company runs (nothing stored), later from a sign-in the user did once (stored sealed); never replaced by a shared secret | proposed; the first step is built, experimental |
| [0047](0047-tokens-signed-with-es256.md) | Tokens signed directly by a key service with ES256: opt-in, for organisations that allow no token key outside a KMS or HSM; one algorithm for each key, never taken from the token; the audit chain follows later for Azure and Google HSM keys | accepted; the verifiers are built, signing is not |
| [0048](0048-post-quantum-cryptography.md) | Post-quantum cryptography in stages: hybrid key exchange (`X25519MLKEM768`) in TLS first and by default, then a second, ML-DSA signature on the audit chain, then ML-DSA as an opt-in for tokens beside Ed25519, ES256 and ES384 | accepted; the key exchange is built, the signatures are not |
| [0049](0049-loopback-hosts-without-a-proxy.md) | A loopback host is reached directly by the server, the CLI and the SDKs, never through a proxy that the environment names | accepted; partly built |
| [0050](0050-console-sign-in-without-a-stored-start.md) | Console sign-in without a stored start: a sign-in in progress is kept in the browser's login cookie, sealed, and takes a place on the server only while the identity provider is asked, in turns and at a bounded rate, with places kept for browsers that signed in before | accepted; built, not in a release yet |

Add a row for each new ADR, and one in [Implementation status](implementation-status.md) while it is `proposed`.
