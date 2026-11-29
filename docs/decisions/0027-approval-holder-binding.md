---
status: proposed
date: 2026-11-29
decision-makers: []
consulted: []
informed: []
---

# ADR-0027. An approval is bound to the holder that asked for it: the DPoP key or TLS client certificate of the gated request, checked on the identical retry and on the approval token

## Context and Problem Statement

An approval (ADR-0009) is bound to the run, the calling hop's lease and the call hash. It is used up in one of two ways: the identical call is retried, and the server takes a granted approval for that run, lease and call hash; or the retry presents the grant's signed approval token, and the server takes the approval it names. The token carried `cnf.jkt` for a DPoP-bound hop, and the token path checked it against the key the request proved. Under ADR-0022 the token of a certificate-bound hop carried no binding, and an approval token with `cnf.x5t#S256` was refused.

The audit of the TLS and client-certificate code on 2026-11-29 (item I1) showed what that leaves open. With `[authzen] allow_unsigned_chain = true`, an authenticated `[[peps]]` entry sends a run's chain without a bearer token. Such a request proves no key and no certificate. Then:

- a PEP's identical retry consumed a granted approval of a DPoP-bound hop, because the identical-retry path checked no binding at all;
- a PEP's identical retry, and the approval token, consumed a granted approval of a certificate-bound hop, because neither the approval nor its token named the certificate.

The approval was meant for the hop whose agent asked for it and whose user or operator granted it. Who may consume it?

## Decision Drivers

- A binding the hop's token has is never dropped on the way to the approval. ADR-0022's rule "once bound, always bound" covers approvals too.
- Both ways of consuming an approval check the same thing.
- Fail closed: a mismatch refuses, and an approval without a binding behaves exactly as before.
- A refused attempt does not destroy the approval. The rightful holder can still use it.
- No change for a deployment that does not use DPoP, certificate binding or `allow_unsigned_chain`.

## Considered Options

- A. Leave the approval unbound and document that a PEP on the unsigned path can consume approvals of every run it decides for.
- B. Store the holder binding of the gated request on the approval and require the consuming request to prove it, on both paths. The approval token carries `cnf.x5t#S256` for a certificate-bound hop.
- C. Refuse `allow_unsigned_chain` for runs whose tokens are bound.

## Decision Outcome

Chosen option: B, with C's wording in the docs: under `allow_unsigned_chain` a PEP is still trusted for the decisions of every chain the server issued, and the docs say so.

- **What is stored.** When a gated call creates an approval, the approval records what the request proved: the DPoP key's thumbprint (`jkt`, as before), the TLS client certificate's SHA-256 (`x5t_s256`, new), or neither. A request proves at most one, because a token has one binding (ADR-0022). A request whose token is bound to neither, and a PEP's unsigned chain, record neither.
- **Identical retry.** A granted approval for the run, lease and call hash is consumed only by a request that proves each binding the approval has, compared in constant time. When several are granted, the oldest one the request satisfies is consumed. When there is none it satisfies but at least one it does not, the call is denied with `approval_invalid` and its diagnostics name the approval. That approval stays granted and nothing is consumed. Before, it was consumed.
- **Approval token.** The token carries `cnf.jkt` for a DPoP-bound hop as before, and now `cnf.x5t#S256` for a certificate-bound hop. The `cnf` must be exactly the request's proved binding, the same rule as `jkt`: a token with `cnf` on a request that proved nothing, or without `cnf` on a request that proved a binding, is refused. The store then checks the approval's own binding again when it takes the approval by id. A refusal is `approval_invalid` and consumes nothing.
- **New pending approvals.** A gated call joins a waiting approval only when the approval has the same binding. So a PEP's unsigned retry of a call a bound hop asked about does not join the hop's approval. While the hop's approval is pending it gets its own unbound one, and once the hop's approval is granted it is denied `approval_invalid`.
- **Audit.** A refused attempt is a `deny` decision record with reason `approval_invalid`, as a wrong-key approval token was before. No member is added to audit records, so their hashes do not change.
- **Storage.** SQLite schema version 6 adds a nullable `approvals.x5t_s256` column. Existing approvals have none and behave as before the upgrade. A file at version 6 is refused by an older build (`SchemaTooNew`), so an older binary never consumes an approval it cannot check.
- **`attenuo approval verify`** gains `--x5t-s256 <thumbprint>|none`, next to `--jkt`.

What a PEP on the unsigned path can do now:

| Approval asked for by | PEP's unsigned retry (identical) | PEP presents the approval token |
| --- | --- | --- |
| a bearer (unbound) hop | consumes it, as before | consumes it, as before |
| the PEP itself | consumes it, as before | consumes it, as before |
| a DPoP-bound hop | refused, `approval_invalid` (was: consumed) | refused, `approval_invalid` (as before) |
| a certificate-bound hop | refused, `approval_invalid` (was: consumed) | refused, `approval_invalid` (was: consumed) |

### Consequences

- Good, because an approval granted for a bound hop is used only by that hop, on every path.
- Good, because the two paths now apply one rule, and the token states the binding a verifier can check offline.
- Good, because a refused attempt leaves the approval granted, so a PEP's or a copied retry cannot burn it.
- Bad, because a deployment that relied on the mixed path breaks: with `allow_unsigned_chain = true`, a PEP that retried calls an agent had gated directly with a DPoP-bound token (released in 0.2.1) or a certificate-bound token. Such a PEP must get its own approval, or the agent retries the call itself.
- Bad, because the Python and TypeScript SDKs' `verify_approval_token` / `verifyApprovalToken` refuse a token with `cnf.x5t#S256` (they know only `jkt`). The SDKs have no certificate-bound tokens, so no SDK flow produces one. The server and `attenuo approval verify` accept it.
- Neutral, because a PEP on the unsigned path is still trusted for every issued chain's decisions. It can ask for approvals of any such run, consume the unbound ones, and get allowed decisions for calls no approval gates. This ADR narrows what it can do with approvals of bound hops, and nothing else.

### Confirmation

- `crates/attenuo-server/tests/cert_bound_tokens.rs`: `a_certificate_bound_hops_approval_is_its_own` (native and forwarded listeners) and `a_dpop_bound_hops_approval_is_its_own` cover these steps:
  - the approval token names the hop's binding;
  - the PEP's unsigned chain is refused with `approval_invalid` both with the token and by identical retry, the refusal is audited, and the approval stays granted;
  - the hop then consumes it over the MCP proxy with the token, and a second approval by identical retry.

  `an_approval_the_pep_asked_for_is_the_peps` (by retry and by token) and `the_approval_route_answers_a_certificate_bound_approval_token` (`GET /approvals/{id}`) complete the server tests.
- `crates/attenuo-audit/tests/approvals.rs`, on both stores: `an_identical_retry_consumes_only_its_holders_approval_adr0027`, and the by-id checks in `approval_taken_by_id_checks_run_hop_call_and_state`.
- `crates/attenuo-audit/tests/migrations.rs`: `a_version_5_file_gains_the_approval_certificate`, a version 5 file with a pending and a granted approval. `sqlite::migrations::tests::a_build_before_migration_6_refuses_a_migrated_file` covers the refusal by an older build.
- Unit tests in `attenuo-token` (`cnf.x5t#S256` on approval tokens, never both members) and in `attenuo approval verify`.

## Pros and Cons of the Options

### A. Document it

- Good, because nothing changes.
- Bad, because a binding the operator turned on would not hold for approvals, the one decision a person made by hand.

### B. Bind the approval to the holder

- Good, because it closes both paths with one rule and changes nothing for unbound approvals.
- Bad, because it needs a schema migration and changes released DPoP behaviour on the identical-retry path.

### C. Refuse the unsigned chain for bound runs

- Good, because it is simple to state.
- Bad, because it would break every PEP deployment on the unsigned path for runs whose tokens are bound, also for calls no approval gates.

## More Information

Related: [ADR-0009](0009-output-labelling.md) (approvals), [ADR-0022](0022-certificate-bound-tokens.md) (certificate-bound tokens), [ADR-0017](0017-private-key-jwt.md) (PEP authentication). The unsigned chain is described in the [AuthZEN reference](../reference/authzen.md) and the [threat model](../spec/threat-model.md).
