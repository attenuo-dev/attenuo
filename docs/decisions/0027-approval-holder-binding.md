---
status: accepted
date: 2026-12-22
decision-makers: [7Mudit]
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
- **Identical retry.** A granted approval for the run, lease and call hash is consumed only by a request that proves each binding the approval has, compared in constant time. When several are granted, the oldest one asked for with exactly the request's binding is consumed, else the oldest unbound one, so a bound hop spends its own approval first. When there is none it satisfies but at least one it does not, the call is denied with `approval_invalid`, and its diagnostics and the decision record (`approval.id`, without `by`) name the approval. That approval stays granted and nothing is consumed. Before, it was consumed.
- **Approval token.** The token carries `cnf.jkt` for a DPoP-bound hop as before, and now `cnf.x5t#S256` for a certificate-bound hop. The `cnf` must be exactly the request's proved binding, the same rule as `jkt`: a token with `cnf` on a request that proved nothing, or without `cnf` on a request that proved a binding, is refused. The store then checks the approval's own binding again when it takes the approval by id. A refusal is `approval_invalid` and consumes nothing. When the token is genuine but its `cnf` is not the request's, the decision record names its approval too.
- **New pending approvals.** A gated call joins a waiting approval only when the approval has the same binding. So a PEP's unsigned retry of a call a bound hop asked about does not join the hop's approval. While the hop's approval is pending it gets its own unbound one, and once the hop's approval is granted it is denied `approval_invalid`.
- **Audit.** A refused attempt is a `deny` decision record with reason `approval_invalid`, as a wrong-key approval token was before, with `approval: {id}` naming the approval it was refused. That member already exists and is omitted on other records, so their hashes do not change.
- **What the approver sees.** Every approval answer (`GET /approvals/{id}`, the admin routes, the console, `attenuo approval show` and `list`) and every approval notice carries `binding`: `none`, `dpop` or `certificate`, with the thumbprint. The admin routes, and the originating user's ID token on `GET` and `POST /approvals/{id}`, add `same_call_waiting`: the other live approvals of the same hop and call with another binding, found through the `(chain_id, call_hash, state)` index and only for a live approval. The console and CLI show it as a warning. A delegation token never gets it, so a hop learns nothing of approvals other holders asked for.
- **Storage.** SQLite schema version 6 adds a nullable `approvals.x5t_s256` column. Existing approvals have none and behave as before the upgrade. A file at version 6 is refused by an older build (`SchemaTooNew`), so an older binary never consumes an approval it cannot check.
- **Offline verification.** `attenuo approval verify` gains `--x5t-s256 <thumbprint>|none`, next to `--jkt`, and the SDKs' `verify_approval_token` / `verifyApprovalToken` gain `x5t_s256` / `x5tS256`. Each checks the exact `cnf` member and value, and a `cnf` must hold exactly one member.

**Twin approvals of one call.** A PEP's unsigned call and the hop's own call of the same tool with the same arguments can each open an approval, because an approval is joined only by a call with the same binding. That happens when the PEP's call comes while the hop's approval is still pending, or the other way round. The two look alike: same run, hop, call and arguments. Only `binding` tells them apart, and its kind alone decides: `dpop` or `certificate` means the hop itself asked, with its bound token; `none` means a request that proved nothing, which a bearer hop makes and a PEP's unsigned chain can make too. The thumbprint is the hop token's `cnf`, which `attenuo token inspect` shows. Granting the PEP's (`binding.kind` `none`) lets the PEP's retry through, which is what the operator approved but perhaps not what they meant. The approver must check `binding` before granting, and take `same_call_waiting` (shown as "another approval for the same call is waiting, asked by a different holder") as a sign that two holders are asking. Once the hop's approval is granted and not yet consumed, the PEP's identical call is denied `approval_invalid` and opens none.

**Not done: refusing the twin.** The stronger fix would be to refuse to create an unbound approval for a hop whose token is bound, so that a PEP's call for a bound hop is denied instead of opening a twin. The lease store does not know a hop's `cnf`: `leases` and `lease_bindings` hold the lease, its parent, its expiry and revocation, and the chain digest, and the hops of a chain carry no `cnf`. It would need a new `cnf` column on `leases`, written by every mint path (hop 0, every exchange, the dev mint), and leases issued before the upgrade would have none, so the rule could not hold for runs that were live at the upgrade. That is a larger change than this one. It is left for later.

*Amended 2026-11-29:* done in [ADR-0033](0033-refusing-twin-approvals.md). The lease store now records the `cnf` thumbprint of every lease's token (table `lease_cnf`, schema version 8), and a PEP's unsigned call that the policy gates is refused `approval_holder_required` for a bound hop, and for any hop whose lease predates the upgrade, instead of opening a twin. The table below is updated there.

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
- Bad, because a PEP and a bound hop can still open twin approvals for one call, and the approver must tell them apart by `binding` (above).
- Neutral, because the SDKs' token verifiers now read `cnf` strictly: a `cnf` with `jkt` and another member, which they accepted before, is refused, as the server refuses it. The server never issues one.
- Neutral, because a PEP on the unsigned path is still trusted for every issued chain's decisions. It can ask for approvals of any such run, consume the unbound ones, and get allowed decisions for calls no approval gates. This ADR narrows what it can do with approvals of bound hops, and nothing else.

### Confirmation

- `crates/attenuo-server/tests/cert_bound_tokens.rs`: `a_certificate_bound_hops_approval_is_its_own` (native and forwarded listeners) and `a_dpop_bound_hops_approval_is_its_own` cover these steps:
  - the approval token names the hop's binding;
  - the PEP's unsigned chain is refused with `approval_invalid` both with the token and by identical retry, the refusal is audited, and the approval stays granted;
  - the hop then consumes it over the MCP proxy with the token, and a second approval by identical retry.

  `an_approval_the_pep_asked_for_is_the_peps` (by retry and by token), `the_approval_route_answers_a_certificate_bound_approval_token` (`GET /approvals/{id}`) and `twin_approvals_of_one_call_show_their_holders` (`binding`, `same_call_waiting`, the record of the PEP's refusal) complete the server tests.
- `crates/attenuo-audit/tests/approvals.rs`, on both stores: `an_identical_retry_consumes_only_its_holders_approval_adr0027`, `an_unbound_approval_is_any_holders_and_a_bound_holder_spends_its_own_first`, and the by-id checks in `approval_taken_by_id_checks_run_hop_call_and_state`.
- `crates/attenuo-audit/tests/migrations.rs`: `a_version_5_file_gains_the_approval_certificate`, a version 5 file with a pending and a granted approval. `sqlite::migrations::tests::a_build_before_migration_6_refuses_a_migrated_file` covers the refusal by an older build.
- Unit tests in `attenuo-token` (`cnf.x5t#S256` on approval tokens, never both members), in `attenuo approval verify` and the CLI's approval views, and in both SDKs' approval-token tests.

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

### Note 2026-12-22: text out of date at acceptance

"Refusing the twin", listed as not done, is ADR-0033.
