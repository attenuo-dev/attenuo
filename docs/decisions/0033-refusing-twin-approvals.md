---
status: accepted
date: 2026-12-22
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0033. The lease store records each hop's token binding, and a PEP's unsigned chain cannot open an approval for a bound hop: refused `approval_holder_required`

## Context and Problem Statement

[ADR-0027](0027-approval-holder-binding.md) binds an approval to the holder that asked for it: the DPoP key or TLS client certificate the gated request proved, or neither. A request that does not prove that binding cannot consume the approval. One case was left open, under "Not done: refusing the twin".

With `[authzen] allow_unsigned_chain = true`, a `[[peps]]` entry sends a run's chain without the agent's token. Such a request proves no key and no certificate. When the policy gates a call, the server opens an approval with no binding for it. If the hop's own token is bound, the hop's own request for the same call opens a second approval, bound to its key or certificate. The two look alike: same run, hop, call and arguments. Only `binding` tells them apart. An approver who grants the unbound one lets the PEP's retry through, which is what they approved, but perhaps not what they meant. ADR-0027 asked the approver to check `binding` and to heed `same_call_waiting`.

The server could not refuse the unbound twin, because the lease store did not know which hops have bound tokens: the hops of a chain carry no `cnf`, and `leases` and `lease_bindings` hold no binding. How can the server refuse to open that approval at all?

## Decision Drivers

- A PEP on the unsigned path never opens an approval that the hop's own bound request would not open. No twin exists for the approver to tell apart.
- Every mint path records the binding: hop 0 from an IdP, every exchange, and the dev and admin mint (`POST /admin/root-token`). A path that forgets it must not look like "bound to nothing".
- Only a thumbprint is stored, never key material. The thumbprint is already public in the token's `cnf`.
- Fail safe for leases issued before the upgrade, without breaking a live run silently: a refusal names its reason.
- No change for a request that presents the hop's token (the MCP proxy, the gateway route, AuthZEN with a bearer), and no change for calls that no approval gates.
- Both stores (SQLite and memory) behave the same. A store that does not implement it does not compile, rather than reading every lease as unbound.

## Considered Options

- A. Leave it as ADR-0027 left it: the approver tells the twins apart.
- B. Record the `cnf` of each lease's token in the lease store, and refuse to open or join an approval when the request does not prove exactly that binding. Leases from before the upgrade have no record and are refused on the unsigned path.
- C. As B, but read a lease with no record as "bound to nothing".
- D. Refuse every approval to a PEP's unsigned chain, bound hop or not.
- E. Put the `cnf` of each hop into the chain itself, so the PEP's chain carries it.

## Decision Outcome

Chosen option: B.

- **What is stored.** A new table `lease_cnf (id, member, thumbprint)`, one row per lease, keyed by lease id like `lease_resources` (ADR-0032). `member` is `jkt` or `x5t#S256`, and `thumbprint` is the SHA-256 thumbprint the token's `cnf` carries. A bearer token gets a row too, with both columns NULL, so "bound to nothing" is a fact the store holds, not the absence of a row. The table refuses a member without a thumbprint, and the store refuses a value that is not 43 base64url characters, so a key or a certificate cannot be stored by mistake. A row is write-once (the same value again is a no-op, another one is `BindingConflict`), is written only for a known lease, and goes with its lease when the lease is pruned.
- **Who writes it.** `register_issued` records it (`LeaseRegistry::record_cnf`) for every token it registers, from the token as signed and read back, after `record_resources` and before the lease is bound to its chain. Every mint path goes through `register_issued`: IdP intake (hop 0), the token exchange, and `POST /admin/root-token`. A PEP's body chain matches only once its last hop's lease is bound (`check_issued`, SR-08), so by then the row exists. A failed write fails the issuance, as a failed `record_resources` does.
- **Who reads it.** The decision pipeline, only when the policy answers `approval_required`, before it looks for a declined approval (ADR-0029) and before it opens or joins one. It reads the row of the chain's last hop (`LeaseRegistry::lease_cnf`) and compares it with what the request proved:
  - a row with a binding: the request must prove exactly that member and thumbprint (constant time). A request with the hop's own token always does. A PEP's unsigned chain proves nothing and is refused;
  - a row with no binding: the request must prove nothing. A bearer hop and a PEP both open, and share, one unbound approval, as before;
  - no row (a lease issued before the upgrade): see below;
  - a store error: refused for an unsigned chain (fail closed). A request with the hop's token proved what its token has, so it is asked as before, and the error is logged.
- **The refusal.** The decision is `deny` with the new reason `approval_holder_required`, recorded in the audit log as a `decision` record with that reason and no `approval` member. No approval is stored or joined, nobody is notified, nothing is charged (a gated call charges nothing). AuthZEN answers `decision: false` with `context.reason` `approval_holder_required` and no `approval_id`. A PEP (which sees diagnostics by default) is told why: the hop's token is bound to a DPoP key or a TLS client certificate, or its lease predates the upgrade, and the hop must ask with its own token. The code is registered in `ERROR_CODES` as a deny reason. On the MCP proxy it would be a `-32003` denial, but it never happens there, because the proxy always has the hop's token.
- **Which requests count as unsigned.** `attenuo_proxy::CallContext` gains `token_presented`, which says that the chain is the chain of a token the request presented, so its holder binding is what that token proved. The MCP proxy (and with it the gateway route) sets it, and AuthZEN sets it when the request has a bearer. It defaults to `false`, so a caller that does not set it, `Pipeline::decide` included, is treated as an unsigned chain (fail closed). It matters only for leases with no row and for store errors. A recorded binding is enforced whatever the flag says.
- **Storage.** SQLite schema version 8 adds `lease_cnf`. A file at version 8 is refused by an older build (`SchemaTooNew`), so an older binary never opens unbound twins on a file whose leases say they are bound.
- **Rust API.** `LeaseRegistry` gains two required methods, `record_cnf` and `lease_cnf`, with no default: a default that recorded nothing would read every lease as "not recorded", and one that answered "bound to nothing" would bring the twin back. `attenuo_audit` gains `LeaseCnf` (`Unrecorded` or `Recorded(Option<Confirmation>)`) and `Holder::proves`. `CallContext` gains `token_presented`; code that builds it with a struct literal must add the field, and code that wants the old behaviour for leases without a row must set it to `true`.

**Leases issued before the upgrade.** Migration 8 cannot fill the table: the server never kept the tokens, and a lease's chain carries no `cnf`. Such a lease has no row, and its binding is unknown. Three readings were possible:

- read it as "bound to nothing" (option C): a PEP keeps opening twins for every bound hop of a run that was live at the upgrade, until the run's leases end;
- refuse every request without a row, the hop's own included: this breaks live runs for no gain, because a request with the hop's token proved what that token has;
- refuse only the unsigned chain (chosen): a PEP gets no approval for a hop of a run that was live at the upgrade, bound or not, until the run is minted again. The hop's own requests, and every call no approval gates, are decided as before.

The chosen reading is fail safe: the only thing it withholds is an approval that might be a twin. It is not silent: the refusal has its own reason code, a `deny` record, and a diagnostic saying that the lease predates the upgrade. It is bounded: leases live for minutes to hours (`[issuer] lease_interval_seconds` and the token's `exp`), so it ends with the runs that were live at the upgrade. A PEP that must keep gating calls of such a run through the upgrade has the agent retry the call itself, or waits for a new run. Upgrade every server process on one database together, stopping the old ones first. The single-writer lock already keeps a second server off the file, and an old build refuses a migrated file (`SchemaTooNew`); an old process that kept writing to the file anyway (for example a copy run without the lock file) would mint leases without a `lease_cnf` row, which read as unknown and are refused for a PEP's unsigned chain. An approval a PEP opened before the upgrade is untouched: it can still be granted and consumed by the PEP, and `binding` and `same_call_waiting` still describe it. A PEP that polls such an approval by sending the identical call again gets `approval_holder_required` while the approval is pending, because a pending approval is only joined, never consumed; once it is granted, the identical retry consumes it as before.

**What a PEP on the unsigned path can do now.** The table of ADR-0027, with a column for opening an approval. "Before" in a cell means as before this ADR.

| Approval for a hop whose token is | PEP's unsigned call the policy gates | PEP's unsigned retry (identical) | PEP presents the approval token |
| --- | --- | --- | --- |
| unbound (bearer), issued after the upgrade | opens or joins an unbound approval, as before | consumes an unbound one, as before | consumes it, as before |
| DPoP-bound, issued after the upgrade | refused, `approval_holder_required` (was: opened an unbound twin) | refused, `approval_invalid`, when the hop's approval is granted (ADR-0027) | refused, `approval_invalid` (ADR-0027) |
| certificate-bound, issued after the upgrade | refused, `approval_holder_required` (was: opened an unbound twin) | refused, `approval_invalid`, when the hop's approval is granted (ADR-0027) | refused, `approval_invalid` (ADR-0027) |
| any, issued before the upgrade | refused, `approval_holder_required` (was: opened an unbound approval) | an unbound approval opened before the upgrade is consumed; a bound one is refused `approval_invalid` | the same as the retry |

Unchanged: the PEP is still trusted for the decisions of every chain the server issued. It can ask for a decision about any issued run, with any arguments, and get allowed decisions for calls no approval gates. It can send a prefix of an issued chain: the decision is then about the ancestor hop, with that hop's own binding and that hop's own approvals, never the bound child's. What it cannot do any more is put an approval in front of a person for a hop whose token is bound.

### Consequences

- Good, because the twin of ADR-0027 cannot be created: for a bound hop, the only approval of a call is the hop's own, so the approver has nothing to tell apart. `binding` and `same_call_waiting` remain for approvals stored before the upgrade.
- Good, because the rule lives in the decision pipeline next to the approval it guards, and is enforced from what the store recorded at issue, not from what a caller says about itself.
- Good, because a gated call the PEP sends for a bound hop is now a clear refusal with its own reason, not a pending approval that can never help the hop.
- Bad, because a deployment that relied on a PEP asking for approvals of bound hops breaks: with `allow_unsigned_chain = true`, the PEP's gated call for a DPoP-bound or certificate-bound hop is now `approval_holder_required`. The hop asks with its own token, or the PEP sends the agent's token as the bearer.
- Bad, because a PEP gets no approval for any hop of a run that was live at the upgrade, bound or not, until those leases end. Documented above and in the changelog.
- Bad, because the database goes to schema version 8 (`lease_cnf`), so a build from before it refuses the migrated file. Back up the file before the upgrade. Each issuance writes one more row, in its own short transaction, like `lease_resources`.
- Neutral, because each gated decision reads one row by primary key. Allowed and denied decisions read nothing more.

### Confirmation

- `crates/attenuo-server/tests/cert_bound_tokens.rs`, over real sockets:
  - `a_peps_unsigned_chain_opens_no_approval_for_a_bound_hop_adr0033`: a DPoP-bound hop (dev mint) and a certificate-bound hop (an exchange, native and forwarded). The PEP's gated call is `decision: false`, `approval_holder_required`, with a diagnostic, no `approval_id`, a `deny` record with the reason and no approval row. The hop's own request still opens its approval. While that one is pending the PEP is refused again and no twin appears. The PEP's ungated call is allowed. Once granted, the PEP is refused `approval_invalid` and the hop consumes it.
  - `a_cnf_that_cannot_be_recorded_fails_the_issuance_adr0033`: with `lease_cnf` inserts refused, the dev mint and an exchange answer 5xx with no token, and no lease binding is written (the record comes before `bind`).
  - `every_mint_path_records_the_tokens_cnf_adr0033`: the dev mint with and without a key, hop 0 from an ID token bound to a certificate, a certificate-bound exchange, and a DPoP parent's exchange.
  - `a_lease_from_before_the_upgrade_gives_a_pep_no_approval_adr0033`: a lease with its row removed, for a bearer hop and a DPoP-bound hop. The PEP is refused, and the hop's own request opens its approval.
  - `an_approval_the_pep_asked_for_is_the_peps`: a bearer hop. The PEP still opens, and consumes, its own approval by retry and by token, and the hop's bearer request joins it. Once declined, the PEP's identical call is `approval_declined`, naming it (ADR-0029).
  - `twin_approvals_of_one_call_show_their_holders` and `a_decline_blocks_only_its_own_holder_adr0029` now build the PEP's approval as one stored before the upgrade, and check that the PEP's new calls are refused.
- `crates/attenuo-server/src/authz/run_lock_tests.rs`: `a_gated_call_opens_an_approval_only_for_the_tokens_holder_adr0033` (each combination of what is recorded, `token_presented` and what the request proved, the default context included) and `an_unreadable_token_binding_refuses_only_an_unsigned_chain_adr0033`.
- `crates/attenuo-audit/tests/leases.rs`, on both stores: `lease_cnf_is_write_once_and_only_for_known_leases` (write-once, `None` recorded, unknown leases, non-thumbprints refused, pruned with the lease), `a_holder_proves_exactly_its_tokens_cnf`, and `an_unreadable_lease_cnf_row_is_a_store_fault` (SQLite).
- `crates/attenuo-audit/tests/migrations.rs`: `a_version_7_file_gains_the_lease_cnf`. `sqlite::migrations::tests::a_build_before_migration_8_refuses_a_migrated_file` covers the refusal by an older build.

## Pros and Cons of the Options

### A. Leave it to the approver

- Good, because nothing changes.
- Bad, because the safety of a bound hop's approval rests on a person reading a `binding` field correctly, every time.

### B. Record the binding, refuse an unproved request, fail safe without a record

- Good, because it closes the twin for every lease issued after the upgrade, on the only path that can create one.
- Good, because the pre-upgrade gap is closed too, at the price of a named refusal for a bounded time.
- Bad, because it needs a migration and a new trait method.

### C. Record the binding, read no record as unbound

- Good, because a PEP's gated calls of runs live at the upgrade work as before.
- Bad, because the twin stays possible for those runs, and nothing tells a person which approvals could be twins.

### D. No approvals for unsigned chains at all

- Good, because it needs no storage.
- Bad, because it breaks every PEP deployment that gates calls of bearer hops, where no twin is possible.

### E. Carry `cnf` in the chain

- Good, because the PEP's chain would carry the binding itself.
- Bad, because it changes the chain format and the digest every lease is bound to, so every issued chain and every verifier would change. A PEP could also leave the member out, so the server would still have to check it against what it issued, which is what B stores.

## More Information

Related: [ADR-0027](0027-approval-holder-binding.md) (approval holder binding, whose "Not done" this closes), [ADR-0029](0029-declined-approvals.md) (declined approvals), [ADR-0022](0022-certificate-bound-tokens.md) (certificate-bound tokens), [ADR-0032](0032-resource-indicators.md) (the `lease_resources` table this follows). The unsigned chain is described in the [AuthZEN reference](../reference/authzen.md) and the [threat model](../spec/threat-model.md).
