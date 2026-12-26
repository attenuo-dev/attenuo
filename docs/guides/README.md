# Guides

Task-oriented guides for people who want to run attenuo or build on it. They describe what the code does today. attenuo is pre-alpha, so read the limits in each guide.

| Guide | Read it when you want to |
| --- | --- |
| [Getting started](getting-started.md) | Build attenuo, run it in front of an MCP server, mint a token, make allowed and denied calls, revoke, and read the audit log |
| [Connect your own MCP server](connect-your-own-server.md) | Put attenuo in front of a server you already have, with the release binaries and no build: allow one tool, see refused calls, revoke, connect a client |
| [Walkthrough](walkthrough.md) | The example config and one delegation by hand: with `curl`, then with the `attenuo` CLI and the Python and TypeScript SDKs |
| [Writing and testing policies](writing-policies.md) | Write Cedar policies for agents (server-scoped `Action::"<server>/<tool>"`), test them offline with `attenuo policy test`, lint them, and run both in CI |
| [Deploying](deploying.md) | Put it somewhere other than your laptop: bind address, the admin listener, TLS, admin token, load limits, key rotation, SQLite backup, lease tuning, logs, Docker and environment overrides, monitoring, and the v0 limits |
| [Integrating MCP clients](integrating-mcp-clients.md) | Write the agent side: send the bearer, exchange tokens hop to hop, handle denials, renew leases, call the AuthZEN endpoint from a non-MCP enforcement point |
| [STDIO MCP servers](stdio-servers.md) | Put a local STDIO MCP server (`npx ...`, a Python script) behind attenuo with `attenuo stdio-bridge`, and know what that does not cover |
| [Binding tokens to keys](binding-tokens-to-keys.md) | Make a leaked token useless: bind tokens to agent keys with DPoP, from the CLI, the SDKs or raw HTTP, and what the server refuses |
| [Identity providers](identity-providers.md) | Connect Keycloak, Auth0, Okta, Entra ID or Google, set up agents and root grants, and use ID-JAG. The Keycloak recipe was run against Keycloak 26.8.2 in dev mode and the SPIRE one against SPIRE 1.16.0 with a join-token attestor; the others are untested |
| [Calling an MCP server as the user](per-user-credentials.md) | Experimental: call an MCP server with a token of the run's own user, got from a token broker your company runs, and not with one shared secret. Tested against a fake broker, and run with Keycloak 26.8.2 in dev mode on loopback |
| [Observability](observability.md) | Send traces of each MCP call to an OpenTelemetry collector, scrape the metrics into it, and follow a span to its signed audit record. The collector configuration was run against OpenTelemetry Collector 0.165.0, and with Jaeger 2.23.0 behind it |
| [Audit records to a SIEM](audit-to-siem.md) | Stream every audit record to Splunk (HTTP Event Collector) or to a signed HTTPS webhook, check the signature, drop duplicates and notice gaps on the receiving side. Untested against a real SIEM |
| [agentgateway](agentgateway.md) | Let agentgateway ask attenuo before it forwards each MCP request (its HTTP `extAuthz` mode), and know what attenuo does not see that way. Run once against agentgateway v1.7.0, on loopback |
| [Production checklist](production-checklist.md) | Go through what a production deployment needs, with links to the four pages below |
| [Backup and restore](backup-restore.md) | Back up a running server (`attenuo audit backup`, not in 0.2.1), restore it, check the restore, and know what restoring an older backup brings back, and what the server ends by itself |
| [High availability on Postgres](high-availability.md) | The experimental Postgres store with two or more servers: what it gives and does not, setting it up (also with the Helm chart), measured failover times, a runbook per alarm and refusal, upgrades, and what a leaked database credential can do |
| [Postgres durability](postgres-durability.md) | The experimental Postgres store: the replication mode, the Postgres settings, what each replication warning means, the rollback reference and checks, and what to do when a rollback is detected |
| [Moving from SQLite to Postgres](migrate-sqlite-to-postgres.md) | The experimental Postgres store: make the schema, rehearse and measure the copy, import a stopped server's SQLite file (`attenuo store import`), what to check, how to go back to SQLite, and what is not carried over |
| [Encrypting stored data](encrypting-stored-data.md) | Not in any release yet: seal the stored content under a key you hold. What it protects and what stays in the clear, making the key, turning it on, and what happens when the key service is out |
| [When the encryption key is lost](lost-encryption-key.md) | Not in any release yet: the runbook for a lost key. Tell a loss from an outage, bring the key back, or go on with a new store, and what to tell auditors |
| [Upgrading](upgrading.md) | Know what versions promise before 1.0, how the database is migrated, why there is no downgrade and no rolling upgrade, and what to check before and after |
| [Turning tenancy on](turning-tenancy-on.md) | Experimental, on main and not in a release yet: make a server or a Postgres cluster that is in use serve several tenants. The order of the steps, what each refusal means, how long a start takes, and the known limits |
| [Importing a tenant](importing-a-tenant.md) | Experimental, on main and not in a release yet: bring in the history of another single-tenant server as a tenant with `attenuo tenant import`, its refusal codes, and the config lines every node needs |
| [Kubernetes hardening](kubernetes-hardening.md) | See what the Helm chart locks down by default, what to add (NetworkPolicy, digest pinning, Pod Security), why it runs one replica on SQLite, and what changes on Postgres |
| [Capacity](capacity.md) | Size the server: decisions per second, latency, database growth per million audit entries, memory, measured on one machine |
| [Admin console](admin-console.md) | Look at the audit log, a decision, a lease tree, the loaded policies and the chain's signatures in a browser; revoke or reload from it if you allow writes |
| [Console sign-in when your company only has SAML](console-saml-bridge.md) | Let operators sign in to the console through a SAML-only identity provider, with Keycloak as a bridge |
| [End console access from your identity provider](console-scim.md) | Let your identity provider end the console sessions of a person who leaves, over SCIM. Setup pages for [Okta](console-scim/okta.md), [Microsoft Entra ID](console-scim/entra-id.md), [authentik](console-scim/authentik.md) and [another provider](console-scim/other-provider.md) |

Suggested order: Getting started, then Identity providers and Integrating MCP clients, then Deploying.

Other places to look:

- [FAQ](../faq.md): why a proxy, how it differs from gateways and policy engines, what happens when it is down.
- [design/server.md](../design/server.md): how a request is decided, with sequence diagrams and error codes.
- [config/example.toml](https://github.com/attenuo-dev/attenuo/blob/main/config/example.toml): every config key, annotated.
- [examples/github-leak-demo](https://github.com/attenuo-dev/attenuo/blob/main/examples/github-leak-demo/README.md): a scripted replay of a real incident.
- [examples/multi-hop-demo](https://github.com/attenuo-dev/attenuo/blob/main/examples/multi-hop-demo/README.md): a planner delegating to a coder, narrowed at each hop, ended by one revocation of the chain.
- [examples/spend-limit-demo](https://github.com/attenuo-dev/attenuo/blob/main/examples/spend-limit-demo/README.md): a shopping agent with a budget for its run, an approval above a per-purchase threshold, and refusals once the budget is spent, against a fake payments server.
- [examples/idp-exchange-demo](https://github.com/attenuo-dev/attenuo/blob/main/examples/idp-exchange-demo/README.md): hop 0 from an OIDC ID token at `POST /token`, with the dev mint off, against a local mock identity provider.
- [examples/claude-agent-sdk](https://github.com/attenuo-dev/attenuo/blob/main/examples/claude-agent-sdk/README.md) and [examples/langchain-agent](https://github.com/attenuo-dev/attenuo/blob/main/examples/langchain-agent/README.md): agent frameworks talking to MCP servers through attenuo, a token per hop.
- [RFC-0001](../spec/rfc-0001-attenuo.md) and the [threat model](../spec/threat-model.md): what the system promises and what it does not.

## Conventions in these guides

- Commands are meant to be run as written. Where one has not been run, the guide says **untested**.
- `$REPO` is your checkout of the repository. `$ATTENUO_ADMIN_TOKEN` is the admin bearer.
- A guide never uses the example admin token or agent secret from `config/example.toml` for anything real.

If a command in a guide does not work as written, that is a bug in the guide. Please open an issue.
