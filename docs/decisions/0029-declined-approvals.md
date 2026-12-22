---
status: accepted
date: 2026-12-22
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0029. A declined approval can block asking again for the same call, as an opt-in

## Context and Problem Statement

A call that a policy gates with `@obligation("approval")` opens an approval (ADR-0009). A person grants or declines it. A decline ends that approval and nothing more. The agent can send the same call again at once. That opens a new approval, notifies the approver again (`[approvals.notify]`), and puts the same question in front of the same person. An agent that keeps asking can wear the person down until they grant the call to make it stop. This is approval fatigue.

The spend-limit demo shows it: after the user declines the large payment, the agent asks for it again, and the user is asked again.

Should a decline stop the agent asking again for a while? Which calls should it stop, and for how long?

## Decision Drivers

- A decline means "not this call, not now". Asking the same thing again at once should not put it back in front of the person.
- Off by default. A deployment that does not set it behaves exactly as today, record for record.
- One holder must not be able to block another holder's calls.
- Asking again while blocked must not grow any state, and the check must cost one bounded lookup.
- No schema migration. Declined approvals are already stored with the data needed.
- The client can tell "declined, do not ask until T" apart from "approval needed".

## Considered Options

- A. Keep today's behaviour and document it.
- B. An opt-in window after a decline in which the same call, from the same hop and holder, is refused without opening an approval.
- C. Make a decline final for the rest of the run.
- D. Rate-limit approval requests per run, whatever the call.

## Decision Outcome

Chosen option: B.

- **The setting.** `[approvals] decline_blocks_retry_seconds`, default 0. At 0 the feature is off and nothing is looked up. The maximum is 86400 (one day). A decline is one person's answer at one moment. A day covers "not today" and a working session. A longer stop belongs to revoking the run's lease, which an operator does on purpose and can see. The value is checked at start, like the rest of `[approvals]`. No reload route reads `[approvals]`, so there is no other path to check.
- **The same call.** The same run (`chain_id`), the same hop (the calling hop's lease), the same call hash (RFC 8785 SHA-256 of `{server, tool, arguments}`, as for approvals), and exactly the same holder binding as the request that asked for the declined approval (ADR-0027): the same DPoP key thumbprint, the same TLS client certificate thumbprint, or neither. The holder match is exact equality, not ADR-0027's "satisfies" rule. Under "satisfies", an unbound approval is satisfied by any request, so a decline of a PEP's unsigned request would block the bound hop. Exact equality keeps each binding to itself.
- **The block.** A decline blocks from its `decided_at` until `decided_at` plus the setting. It does not depend on the approval's own `expires_at`. When several declines match, the latest end wins. Only declines count: a granted, consumed or expired-while-pending approval blocks nothing.
- **Where it is checked.** In the decision pipeline, only when the policy's answer is `approval_required`, after the lease, capability, run-limit and policy stages. A call the policy allows or denies is not touched. So a block never allows anything, and it never turns a policy denial into something else. A granted approval waiting for the call is taken before this point, as before, so the block cannot stop a grant from being used.
- **The answer.** The call is denied with reason `approval_declined`. This reason code already existed: it is the `reason` of the `approval_grant` record that declined an approval. The deny decision reuses it, because it says the same thing. It is now in `ERROR_CODES` and the HTTP API's table: JSON-RPC `-32003`, with `data.approval_id` (the declined approval) and `data.blocked_until` (RFC 3339). AuthZEN gives the same in `context.reason`, `context.approval_id` and `context.blocked_until`. A client tells the two cases apart by the reason (`approval_required` with `-32008`, or `approval_declined` with `-32003`). It needs no new error code. `blocked_until` says when asking again makes sense.
- **What is written.** One `decision` record, as for any denial, with `approval: {id, blocked_until}`. `blocked_until` is a new optional member of `approval`, left out when absent, so the hashes of every other record are unchanged. No approval is stored, no `approval_request` is recorded, and no notice is sent. `attenuo_approvals_reask_refused_total` counts these refusals.
- **Lifting a block.** There is no route to lift a block. The approvals API has grant and decline for pending approvals only, and a block is not an approval. Adding a "lift" verb would add a decision a person makes about a call they have not seen again. The block runs out at `blocked_until`. Until then an operator can revoke the run, or restart with a lower setting, which applies at once because the block is computed on each request, not stored.
- **Storage and cost.** No migration. An approval row already holds `chain_id`, `lease`, `call_hash`, `state`, `decided_at`, `jkt` and `x5t_s256`. The lookup reads the run's declined approvals for the call hash through the existing `approvals_call_idx` index on `(chain_id, call_hash, state)`. Declined rows are made only by a person declining, and at most 32 approvals of a run are pending at a time, so the rows read stay few. A blocked request writes nothing but its decision record, as every denial does, so asking again while blocked grows no approval state.
- **A store error** reading declined approvals fails open to today's behaviour: the call is gated as `approval_required`, and a person still has to approve it. The error is logged, in the diagnostics, and counted in `attenuo_approvals_decline_lookup_errors_total`, so a store that keeps failing, which turns the block off in effect, shows on a dashboard. Failing closed here would deny calls a person could approve, on a feature meant only to save the person a question.
- **The dry run.** `POST /admin/policies/evaluate` never looks up stored approvals, so it does not apply the block: a call the policy gates answers `approval_required` there even while a real call would get `approval_declined`.
- **Clock changes.** `blocked_until` is an absolute time, compared with the server's clock. Setting the clock back makes a block last longer; setting it forward ends it early.
- **A re-ask racing the decline.** The declined approvals are read before, and outside, the transaction that opens a new approval. A re-ask that reads them just before the decline commits, and opens its approval just after, opens one new pending approval and sends one notice. Re-asks after that find the decline, or join that pending approval. So a race costs at most one extra prompt per decline and holder, and that prompt grants nothing by itself: a person still has to approve it. Checking inside the transaction would need a new store method on both stores, and the decision record, which is written before the approval is opened, would have to change after it. That is not worth one extra prompt.

### What an agent can vary to get past the block

| The agent changes | Blocked? | Why this is acceptable |
| --- | --- | --- |
| nothing, asks again inside the window | yes | this is the case the setting is for |
| the arguments (another amount or recipient) | no | another call hash is another call. The person sees the new arguments and decides on them. Near-copies are bounded only by the 32 pending approvals per run and `ttl_seconds`. |
| how the same arguments are written (key order, whitespace, `1000` as `1e3` or `1000.0`) | yes | the call hash is over the canonical JSON (RFC 8785) of `{server, tool, arguments}`, so these give the same hash |
| arguments with the same effect on the upstream: an extra or `null` argument the upstream ignores, a string that is the same under Unicode normalization or case folding, `"1000"` where the upstream reads it as the number 1000 | no | attenuo compares JSON values, not what the upstream makes of them, so each is a new call. The new request shows the varied arguments, and the person sees them. A catalog that declares the tool's inputs, and a policy or token constraint that refuses unknown or mistyped ones, narrows this. |
| the `server` name: the same upstream configured twice under two names | no | the server name is part of the call hash. Configuring one upstream under two names is the operator's choice; the new request names the other server. |
| the hop: it delegates to a sub-agent, which asks | no | blocking it would let one hop's decline block another hop. Each exchange is audited, the sub-agent's request names its own lease, and the approver sees which hop asks. |
| the run: a new login | no | a new run needs the user to log in again. That is the user's own act. |
| the holder on the same hop | only where nothing is proved | a bound hop's key or certificate is fixed by its token's `cnf` and every child keeps it (ADR-0022), so the hop cannot change it. The one other holder on a hop is a PEP's unsigned chain (`[authzen] allow_unsigned_chain`), which proves nothing. A bound hop and a PEP do not block each other. A bearer hop and a PEP both prove nothing, so they count as one holder, as they do for consuming an approval (ADR-0027). |
| time: it waits until `blocked_until` | no | by design. The block is a pause, not a verdict. |

### One holder cannot block another

A decline blocks only requests whose binding is exactly the one that asked for the declined approval. A PEP on the unsigned path cannot get a bound hop's call blocked by asking for it and having that declined. A bound hop's decline does not block the PEP either. The only shared case is unbound requests: a bearer hop and a PEP's unsigned chain prove the same thing, nothing, and the server cannot tell them apart. There the decline of one blocks the other. A PEP on the unsigned path is already trusted for every decision of every issued chain, and can consume the bearer hop's approvals (ADR-0027), so this adds no power it lacks. A hop never blocks another hop, because the lease is part of the match.

### Consequences

- Good, because a person who declines a call is not asked the same question again by the same agent for a time they choose.
- Good, because the agent gets a clear answer, `approval_declined` with `blocked_until`, and can stop instead of retrying.
- Good, because at the default 0 decisions do not change: no lookup runs, no record or hash changes, and the reasons and codes clients already see are the same. The metrics output gains the two new counters, at 0.
- Bad, because an agent that changes the arguments or asks through a sub-agent is not blocked. This setting removes the cheapest repeat, not every repeat.
- Bad, because there is no way to lift one block. A person who changes their mind waits, or the operator revokes the run.
- Bad, because an older build cannot verify a log that holds a blocked record: it reads the record without `blocked_until`, so the hash it computes does not match, and it reports the chain as broken there. This happens only once the setting is on. Readers of the log are upgraded with the server.
- Neutral, because the Rust API gains fields and a type: `AuthDecision.declined`, `PipelineDecision.declined`, `ApprovalInfo.blocked_until`, `DeclinedApproval` and `Holder::is_holder_of`. Code that builds these structs with literals must add the field.
- Neutral, because the evaluation harnesses do not set the key. At 0 the pipeline returns before any lookup, so their runs are as before.

### Confirmation

- `crates/attenuo-server/tests/approvals.rs`, over real sockets with a manual clock:
  - `by_default_a_declined_call_can_be_asked_for_again_adr0029`;
  - `a_declined_call_is_not_asked_for_again_inside_the_window_adr0029`: the refusal, its record and metric, no new approval or `approval_request`, other arguments still gated, the block's end;
  - `an_approved_or_expired_approval_does_not_block_adr0029`;
  - `a_decline_blocks_only_the_hop_that_asked_adr0029`;
  - `authzen_answers_a_blocked_reask_adr0029`;
  - `the_block_is_bounded_at_start_adr0029`.
- `crates/attenuo-server/tests/approval_notifier.rs`: `a_blocked_reask_notifies_nobody_adr0029`.
- `crates/attenuo-server/tests/cert_bound_tokens.rs`: `a_decline_blocks_only_its_own_holder_adr0029`, between a DPoP-bound hop and a PEP's unsigned chain.
- `crates/attenuo-server/src/authz/run_lock_tests.rs`:
  - `a_decline_blocks_its_exact_holder_until_the_block_ends_adr0029`;
  - `off_or_unreadable_the_call_is_asked_as_before_adr0029`, with the lookup error counter;
  - `the_block_applies_only_to_a_call_the_policy_gates_adr0029`: a policy reloaded to permit the call allows it inside the window, and a revoked lease is refused `lease_revoked` without naming the decline;
  - `a_granted_approval_is_used_before_the_block_is_checked_adr0029`: after `k1`'s decline, a granted unbound approval is still used by `k1`, and `k1`'s next call is blocked.
- `crates/attenuo-audit/tests/approvals.rs`: `is_holder_of_is_exact_where_satisfies_is_not`. `crates/attenuo-audit/tests/audit.rs` pins the hash of a record with `blocked_until` and checks the others are unchanged.
- `examples/spend-limit-demo` turns the setting on and shows the refused re-ask.

## Pros and Cons of the Options

### A. Document it

- Good, because nothing changes.
- Bad, because the person has no way to stop being asked the same thing.

### B. An opt-in window per call, hop and holder

- Good, because it stops the plain repeat, writes nothing new, and needs no migration.
- Good, because it cannot be used to block another holder or hop.
- Bad, because a changed argument or another hop gets past it.

### C. A decline is final for the run

- Good, because it is simple to state.
- Bad, because a person who declines "not now" could never approve the call in that run, and a run can last long.

### D. A rate limit on approval requests per run

- Good, because it also bounds requests with changed arguments.
- Bad, because it would block calls the person has never seen and might approve, and it needs a counter that grows with asks. The 32 pending approvals per run already bound how many wait at once.

## More Information

Related: [ADR-0009](0009-output-labelling.md) (approvals), [ADR-0027](0027-approval-holder-binding.md) (holder binding), [ADR-0022](0022-certificate-bound-tokens.md) (one binding per token). The setting is in the [configuration reference](../reference/config.md#approvals), and the answer in the [HTTP API reference](../reference/http-api.md#approvals).
