# Glossary

The words attenuo uses, in alphabetical order. Each entry says what the word means here, and links to the page with the full detail.

- **Approval**: a person's or operator's yes to one exact gated call. A policy can make a call wait for an approval. See [Writing policies](../guides/writing-policies.md#asking-for-approval-after-untrusted-output).
- **Attenuation**: the rule that a hop can pass on only what it holds, or less. A sub-agent cannot get a wider capability than the agent that started it. See [Capabilities and attenuation](capabilities-and-attenuation.md).
- **Audit log**: the hash-chained record of every decision, token and lease change. Changing or removing a record can be detected. See [Audit log](audit-log.md).
- **Capability**: one permission in a token: which MCP server and tool a hop may call, and the argument checks that apply. See [Capabilities and attenuation](capabilities-and-attenuation.md).
- **Cedar**: the policy language attenuo uses for the rules that go beyond capabilities. See [Writing policies](../guides/writing-policies.md).
- **Checkpoint**: a signed marker of the audit log's head at a given point. It shows that history before it was not rewritten or cut short. See [Audit log](audit-log.md).
- **Decision**: the allow or deny answer for one call, with a reason. Every decision is written to the audit log. See [Enforcement points](enforcement-points.md).
- **Delegation chain**: the record of who is acting for whom: the person a run is for, then each agent in order, root first. See [Delegation chain](delegation-chain.md).
- **DPoP**: demonstrating proof of possession (RFC 9449). A token can be bound to a key, and each request must carry a signed proof made with that key, so a stolen bearer token alone is not enough. See [Binding tokens to keys](../guides/binding-tokens-to-keys.md).
- **Enforcement point**: the place where a call is actually stopped or let through. attenuo has two: the MCP proxy and the AuthZEN endpoint. See [Enforcement points](enforcement-points.md).
- **Hop**: one agent's place in a delegation chain. Hop 0 is the first agent, to which the user's credential is given. See [Delegation chain](delegation-chain.md).
- **ID-JAG**: an identity assertion JWT authorization grant, an IETF OAuth draft. An identity provider issues it to say that a client may act for a user toward a resource. attenuo can take one as the credential at hop 0. See [Identity providers](../guides/identity-providers.md#id-jag).
- **Lease**: a short-lived "this hop is still allowed" record. Every hop has one. Revoking a lease stops every call made under it, on the next request. See [Leases and revocation](leases-and-revocation.md).
- **PDP** (policy decision point): the part that decides allow or deny. In attenuo it is the pipeline that checks leases, run limits, approvals and Cedar policy. See [Enforcement points](enforcement-points.md).
- **PEP** (policy enforcement point): the part that stops or lets through the call and asks the PDP. In attenuo the MCP proxy is a PEP, and so is any component that calls the AuthZEN endpoint. See [Enforcement points](enforcement-points.md).
- **Run**: everything one user request sets off, from hop 0 down through every sub-agent. Run limits and taint are counted per run. See [Delegation chain](delegation-chain.md).
- **Run limit**: a cap on how many calls, or how much of some argument, a run may use. When a run is over its limit, the call is denied with `budget_exhausted`. See [Run limits](../guides/writing-policies.md#run-limits).
- **Tainted run**: a run that has read untrusted output, such as a tool result from outside. A policy can then ask a person before a risky call. Each decision on a tainted run records which results tainted it. See [Writing policies](../guides/writing-policies.md#asking-for-approval-after-untrusted-output).
- **Token**: the signed JWT that carries the delegation chain and the capabilities of one hop. See [Delegation chain](delegation-chain.md).
