---
status: accepted
date: 2026-12-26
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0049. A loopback host is reached directly by the server, the CLI and the SDKs, never through a proxy that the environment names

## Context and Problem Statement

`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` tell a program which proxy to use. The HTTP libraries attenuo uses read them by themselves, and apply them to a loopback host too unless `NO_PROXY` names it.

A loopback host is this machine. A proxy on another machine cannot reach it: it would connect to its own loopback address. And attenuo accepts plain `http://` for loopback hosts in many places, because such a request does not leave the machine.

So far each connection had its own answer. [ADR-0030](0030-upstream-credentials.md) decided it for upstreams with a credential, and Vault, token brokers and the audit export follow the same rule. What is the rule for all of them?

## Decision Drivers

- What a configuration says about a loopback URL holds in every environment the program is started in.
- One rule, so that a reader does not have to look up each connection.
- A network where every connection to the outside goes through a proxy keeps working.
- No new setting.

## Considered Options

- A. A loopback host is reached directly, everywhere. Every other host as the variables say.
- B. Leave it to the operator to put the loopback hosts in `NO_PROXY`.
- C. Decide for each connection, as so far.
- D. Never use the proxy variables.

## Decision Outcome

Chosen option: A.

**The rule.** A request whose URL names a loopback host goes straight to it, whatever `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` say, and whatever the scheme. A request to any other host follows the variables, unless the connection uses no proxy at all, as the audit export ([ADR-0036](0036-audit-export-to-siem.md)), the requests to the Kubernetes API and every connection to a URL in a tenant's file ([plan of multi-tenancy](../design/multi-tenancy-plan.md)).

**What a loopback host is.** `localhost`, an address in `127.0.0.0/8` in any spelling a URL allows, and `[::1]`: `url_host_is_loopback` in `crates/attenuo-kms/src/net.rs`. No other name is one, not even a name under `.localhost`, since a resolver may send it elsewhere.

**Decided for each request, by its URL.** A URL can come from a document that was fetched, such as the `jwks_uri` of an identity provider, and name another host than the URL the document came from.

**Where it holds.**

| Connection | State |
| --- | --- |
| Upstream with a credential, Vault, token brokers | Built before this ADR |
| Cloud key services | Built before this ADR for plain `http://` and for a loopback address; `https://localhost` is to be built |
| The CLI and the Python SDK | Built |
| Key fetches: `[[idps]]`, `[[actor_trust]]`, `[[wag_issuers]]`, `jwks_url` of a client, SPIFFE bundles; and the sign-in to the console, with its token request | Built |
| Audit sinks, approval and lease webhooks, traces (OTLP) | To be built |
| Upstream without a credential | To be built once this ADR is accepted |
| The TypeScript SDK | Reads no proxy variable. Node's `fetch` does when Node is told to, and the README says what to put in `NO_PROXY` |

**What it replaces.** In ADR-0030, under "No forward proxy of the environment, and `localhost` pinned", the sentence "Upstreams without a credential keep the shared client as before." With this ADR an upstream without a credential on a loopback host is reached directly. The words "loopback hosts included" in the same paragraph then hold for no upstream. The rest of it stays. A plain `http://` upstream without a credential on another host keeps the environment's proxy: some networks need it, and the request holds no secret of attenuo's.

### Consequences

- Good, because a loopback URL means the same with and without a proxy in the environment, and there is one rule to remember.
- Good, because a proxy for the outside can be set for the whole host without a list of exceptions for attenuo.
- Bad, because a debugging proxy on the same machine does not see these requests through the variables. It has to be a reverse proxy that the URL in the configuration names.
- Bad, because a client that serves both kinds of host needs two connection pools.

### Confirmation

Each connection built with this ADR has a test in which the variables name a proxy that notes its requests; those of the server and the CLI run in a process of their own. The request arrives at the loopback server and none at the proxy. The tests of the key fetches are in `crates/attenuo-server/src/idp/fetch_proxy_tests.rs`, that of the console's sign-in is `a_provider_on_loopback_is_reached_directly`, those of the CLI are in `crates/attenuo-cli/tests/proxy.rs`, and those of the Python SDK in `sdk/python/tests/test_proxy.py`.

## Pros and Cons of the Options

### A. A loopback host is reached directly, everywhere

- Good, because it needs nothing from the operator.
- Good, because no working setup with a proxy on another machine depends on the opposite: that proxy cannot reach the host the URL means.
- Bad, because it differs from what `curl` and most HTTP libraries do.

### B. Leave it to `NO_PROXY`

- Good, because it is what other programs do.
- Bad, because a forgotten entry changes where a request goes, and the spelling matters: some libraries want `[::1]`, others `::1`.

### C. Decide for each connection

- Good, because nothing changes.
- Bad, because the answer depends on which connection it is.

### D. Never use the proxy variables

- Good, because it is the simplest rule.
- Bad, because a server in a network without direct access to the outside could not reach its identity provider.

## More Information

Related: [ADR-0030](0030-upstream-credentials.md) (upstream credentials) and [ADR-0046](0046-per-user-upstream-credentials.md) (token brokers). The keys are in the [configuration reference](../reference/config.md) and the CLI's part in the [CLI reference](../reference/cli.md#global-options).

2026-12-26: the audit sink (delivery and reading back), the webhooks of approvals and leases, the traces and a cloud key service at `https://localhost` are built too. Their tests are in `crates/attenuo-server/src/delivery_proxy_tests.rs`. Of the table above, the upstream without a credential is left to build.

2027-01-01: the upstream without a credential is built too, and nothing of the table above is left to build. Its test is `crates/attenuo-proxy/tests/upstream_env_proxy.rs`.
