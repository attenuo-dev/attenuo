---
status: proposed (amended 2026-12-25, see [More Information](#more-information))
date: 2026-12-04
decision-makers: []
consulted: []
informed: []
---

# ADR-0039. Multi-tenancy and console SSO: tenants in one process and one database with a tenant id on every row, one audit chain and one signing key per tenant, tenant config in files, OIDC login for the console

## Context and Problem Statement

attenuo serves one organisation per deployment. Every setting that says who may do what is global: one issuer, one key, one policy file, one list of agents, IdPs and upstreams, one set of operators, one audit chain. A company with several teams, or a platform team that runs attenuo for many internal customers, has to run one deployment per team today. Each needs its own database, its own keys, its own Helm release and its own on-call.

The console has a second gap. An operator logs in by pasting a static token. There is no single sign-on, no link to the company's groups, and no second factor.

This ADR decides how one deployment serves many tenants, without letting one tenant read or change another's state, and how the console logs in through the company's identity provider. A single-tenant deployment must keep working unchanged. The build plan is in the [multi-tenancy plan](../design/multi-tenancy-plan.md).

Three choices need the project owner. They are marked **Owner decision** below, each with a recommendation. Everything else is recommended and can be changed in review.

### What the code does today

Read from `main` at 7a0fd9d0.

- **One state for the whole server.** `AppState` holds one key set, one pipeline, one policy reload lock, one operator set, one `[[root_grants]]` list, one IdP registry, one client list, one actor trust registry and one notifier of each kind (`crates/attenuo-server/src/state.rs` lines 23 to 163).
- **One issuer.** `[issuer] issuer` and `audience` are the `iss` and `aud` of every token (`crates/attenuo-server/src/config.rs` lines 843 to 849). The verifier refuses any other `iss` (`crates/attenuo-token/src/verifier.rs` line 252). An ID-JAG must carry `[issuer] issuer` as its `aud` (`crates/attenuo-server/src/idp/mod.rs` lines 291 to 295).
- **One key, used for more than tokens.** The issuer key signs tokens, approval tokens, audit checkpoints and prune anchors (`crates/attenuo-server/src/issuer_keys.rs` lines 7 to 13). The DPoP nonce key and the subject digest key are derived from the start-up key (lines 20 to 24).
- **One policy engine.** `SharedPolicy` holds one engine, swapped whole on reload (`crates/attenuo-server/src/authz/shared_policy.rs` lines 9 to 20). The Cedar schema already declares a user attribute named `tenant` (`crates/attenuo-policy/src/schema.rs` line 189), and `[[idps]] tenant` is already a config key for ID-JAG (`config.rs` lines 3308 to 3313). Both mean the IdP's tenant, not an attenuo tenant.
- **Operators have a role, not a scope.** `AdminRole` is `viewer`, `operator` or `admin` (`crates/attenuo-server/src/operators.rs` lines 48 to 55). `AdminIdentity` is a name, a role and an expiry (lines 93 to 101). The audit subject is `urn:attenuo:admin:<name>` (lines 117 to 123). `ROUTE_ROLES` is one table of least roles per route (lines 597 to 632). `require_admin` hashes the bearer, compares it with every credential and checks the role (`crates/attenuo-server/src/routes/admin.rs` lines 68 to 127).
- **Store methods take bare ids.** `revoke(lease, ...)`, `approval(id)`, `revoke_selected(selector)` and the rest have no tenant (`crates/attenuo-audit/src/store.rs` lines 152, 349 to 360, 515). Lease ids are random UUIDs made by the issuer (`crates/attenuo-token/src/issuer.rs` line 612), so they do not collide, but nothing stops one caller from naming another's.
- **Some keys are names, not UUIDs.** `lease_sessions` is keyed by `(session, server)`. `user_windows` is keyed by an HMAC of `[issuer, subject]` (`crates/attenuo-audit/src/sqlite/schema.rs` lines 102 to 108 and 189 to 200). Two tenants that trust the same IdP would share one user window.
- **One audit chain.** `audit` has `seq INTEGER PRIMARY KEY` (`sqlite/schema.rs` line 13). Postgres has one head row, `audit_head` with `CHECK (id = 1)` (`crates/attenuo-audit/src/postgres/migrations.rs` line 261), and one epoch row (line 276). A checkpoint signs `(seq, head_hash, at, kid)` and nothing that names the chain (`crates/attenuo-audit/src/checkpoint.rs` lines 57 to 59). An empty log starts at one fixed `GENESIS_HASH` (`checkpoint.rs` line 33).
- **Postgres roles are cluster-wide names.** `attenuo_migrate`, `attenuo_runtime`, `attenuo_prune` and the two runtime logins are fixed names (`postgres/roles.sql` lines 52 to 67). The schema name is configurable (`postgres/mod.rs` lines 38 and 247 to 249). The start-up check refuses a login with `BYPASSRLS` (`postgres/privileges.rs` lines 7 and 117).
- **Limits are global tables.** A rate-limit table refuses new keys once every tracked key is inside its minute (`table_full`, `crates/attenuo-server/src/limits.rs` lines 21 to 33). The replay store answers `503 replay_cache_full` for everyone once it is full (`crates/attenuo-server/src/replay.rs` lines 27 to 28 and 87 to 94). The in-flight cap is one semaphore.
- **The console holds a static token in page memory.** It sends it as a bearer and stores nothing (`crates/attenuo-server/ui/api.js` lines 1 to 11). The console design already says to move to a short-lived server session in a `__Host-`, `HttpOnly`, `SameSite=Strict` cookie with a CSRF token once operators log in through an IdP ([admin console design](../design/admin-console.md), "How the browser holds the admin token", and question 1).
- **The console listener is plain HTTP.** It is served with `Plain` (`crates/attenuo-server/src/lib.rs` line 1299) on `127.0.0.1:9101` by default. It is on its own port because the main listener serves upstream content, and a hostile upstream must not run script next to the admin token (`crates/attenuo-server/src/admin_ui.rs` lines 4 to 7).
- **Reads are not audited.** What a viewer looked at is not recorded ([threat model](../spec/threat-model.md#attacker-capabilities), A8).
- **ADR-0037 left room.** It lists multi-tenancy and customer-held keys as out of scope, "room left (one configurable schema; the hash covers the canonical plaintext)" ([ADR-0037](0037-postgres-and-high-availability.md) section 8 and section 14).

## Decision Drivers

- No tenant can read or change another tenant's state, through any route, with any credential it can hold.
- A single-tenant deployment keeps its config, its routes, its tokens, its chain and its records, byte for byte, unless the operator turns tenancy on.
- A tenant can verify its own audit chain without seeing anyone else's.
- What a platform operator can do to a tenant is stated plainly, and is visible to the tenant.
- One tenant cannot use up the capacity of the others.
- The console logs in through the company's IdP, with roles from its groups, and the CLI keeps its static tokens.
- SQLite and Postgres both support it, as ADR-0037 requires.

## Considered Options

Isolation (Owner decision 1): **M1 one process and one database, a tenant id on every row**; M2 one database schema (or SQLite file) per tenant, one process; M3 one process and one database per tenant (today's answer).

Tenant config (Owner decision 2): **C1 files, one directory per tenant**; C2 rows in the database, managed through the admin API.

Tenant on the wire: **W1 a path prefix `/t/{tenant}`**; W2 one host name per tenant; W3 from the token only.

Token issuer: K1 one issuer and key, tenant in a claim; **K2 one issuer URL and one key per tenant**.

Policy: P1 one policy set with tenant conditions; **P2 one set per tenant, plus a platform guard set evaluated apart**.

Audit (Owner decision 3): A1 one chain with a tenant field; **A2 one chain per tenant**; A3 one chain per tenant and one signed tree over all heads.

Postgres enforcement: R1 tenant filters in the code only; **R2 filters in the code and row-level security**.

Console login: **L1 OIDC authorization code with PKCE and a server session**; L2 OIDC in the browser with tokens in page memory; L3 SAML.

## Decision Outcome

M1, C1, W1, K2, P2, A2, R2 and L1. Tenancy is off by default: `[tenancy] enabled = false`, and a deployment without that section behaves exactly as today.

### 1. Tenant model and threat model

**What a tenant is.** A tenant is a named, isolated set of: agents and PEPs, IdPs and actor trust, root grants, upstreams and their credentials, a policy set and schema, a signing key and issuer URL, operators and console role mappings, notifiers and export sinks, and the state they create (leases, approvals, run limits, user windows, sessions, labels, spans, audit records).

**Names.** A tenant name is 1 to 40 characters of `a-z`, `0-9` and `-`, starting with a letter. It is fixed for the tenant's life, because it is part of the issuer URL, the chain genesis and every record. `default` and `platform` are reserved, and so is any name that starts with `attenuo`. A tenant may also have a display name, which can change.

**The default tenant.** Every deployment has one tenant named `default`. It is built from the top-level config sections as today. Its routes have no prefix, its issuer is `[issuer] issuer`, and its chain is the existing chain. A single-tenant deployment is a deployment with only the default tenant.

**Owner decision 1: the isolation level.** Recommended: **M1**.

| | M1: tenant id on every row | M2: schema or file per tenant | M3: deployment per tenant |
|---|---|---|---|
| Isolation | In the code, plus row-level security on Postgres | By the database: a forgotten filter reads nothing of another tenant | Full: separate processes, keys and databases |
| Leader fence, migrations, roles | One of each, as today | One fence, one migration run and one pool per schema; roles are cluster-wide names (`roles.sql` lines 52 to 67), so they are shared anyway | One of each per tenant |
| Cost per tenant | A directory of files | A schema or file, a pool, a migration | A release, a database, an on-call |
| Cross-tenant platform work (signer, prune, maintenance, metrics) | One pass over all tenants | One pass per schema | None needed |
| Today | Not possible | Not possible | Works now |

M2 looks safer, but most of its strength is lost in one process: the same process holds every pool, every key and every tenant's files, so a bug that picks the wrong pool is as bad as a bug that forgets a filter. It also multiplies the leader fence, the migrations and the start-up checks that ADR-0037 built for one schema. M3 stays the answer for a customer who needs hard isolation, and the docs will say so. M1 with R2 (section 7) gives two independent lines on Postgres and one on SQLite, backed by cross-tenant tests on every store method.

**Threat model.** New attacker capabilities, added to the [threat model](../spec/threat-model.md#attacker-capabilities):

- **A9. A tenant's agent, PEP or user** holds valid credentials for tenant A and tries to act in tenant B: present A's token, approval token, lease id, approval id, session id or chain at B's routes; or fill a shared table so that B is refused.
- **A10. A tenant admin** controls tenant A's operators, policies, agents, IdPs, upstreams and notifiers (within what the platform lets the tenant's files hold) and tries to read or change B, or to reach the network from the attenuo host.

What must hold against A9 and A10: tenant B's operators, agents, tokens, policies, leases, approvals, run limits, user windows, signing keys and audit records are not readable and not changeable by A. A's requests are refused at B as if A's credentials did not exist (`404` for unknown names, `401` for tokens), so A cannot even learn which of B's ids exist.

**What a platform operator may do.** The platform operator runs the host and the database, so it can do anything a database owner can do today (ADR-0037 section 8). The design does not pretend otherwise. It makes access visible instead:

- Platform roles manage tenants, listeners, TLS, the cluster, the platform guard policy and the platform chain. They do not include reading or changing a tenant's state.
- To act inside a tenant, a platform admin calls `POST /admin/tenants/{tenant}/access` with a reason. This appends a `platform.access` record to the tenant's chain and to the platform chain, and gives the operator that tenant's `admin` role for at most one hour. The tenant sees it in its own log.
- What is not protected: a platform operator with host or database access who goes around the API; side channels such as timing; and capacity beyond the fair shares of section 8.

### 2. Where tenants are defined

**Owner decision 2: files or the database.** Recommended: **C1, files**.

- **C1.** `[tenancy] directory` names a directory. Each subdirectory is one tenant, named after it, with a `tenant.toml` and the files it names (policy, keys, CA files). `POST /admin/tenants/reload` (platform admin) reads the directory and adds, changes or disables tenants. Each tenant also has its own reload routes for its policy, agents, keys and operators, as today. This matches how attenuo works now: files are the source of truth on every node, standbys publish their digests, and a takeover loads them (ADR-0037 section 13). A team can own its tenant's directory in Git.
- **C2.** Tenants, policies and agents live in database rows, created through the admin API. It allows self-service without access to the host. But it is "config in the database", which ADR-0037 put out of scope, and it needs versioned config rows, an audit record that holds each change, and an import and export path for Git users.

C1 first. C2 can come later on top of the same tenant registry, as a second source.

**What a `tenant.toml` may hold:** `[issuer]` (lifetimes only; `issuer` and `audience` are derived, and the key location is set by the platform, see below), `[policy]`, `[[idps]]`, `[[agents]]`, `[[peps]]`, `[[actor_trust]]`, `[[root_grants]]`, `[[upstreams]]`, `[[ext_authz]]`, `[approvals]` and `[approvals.notify]`, `[leases.notify]`, `[[audit.export]]`, a subset of `[audit.retention]` within the platform's limits, `[limits]` shares within the platform's limits, `[[operators]]` (static tokens, tenant-scoped) and `[[console_roles]]` (section 9). Everything else (listeners, TLS, store, sink, metrics, telemetry, logging, `[dev]`, `[admin_ui]`) is platform-only, and a tenant file that sets it is refused.

**File paths.** A team may own its tenant's directory, so a path in a `tenant.toml` is input from that tenant (A10). Every path it names must be relative, must not contain `..`, and must still be inside the tenant's own directory after symbolic links are resolved. Anything else is refused at load. Without this rule a tenant could name another tenant's file, or any file the server can read, as its policy file and read it back through the admin API.

**Keys are not in the tenant's directory.** A `tenant.toml` cannot say where its signing key is. The platform decides: `[tenancy] keys_directory` holds one subdirectory per tenant, outside the tenant directories, or `[tenancy.vault] key_prefix` gives each tenant the Vault Transit key `<key_prefix><tenant>`. So a private key never sits in a directory a team keeps in Git, and tenant A cannot name tenant B's key as its own.

**Egress.** A tenant file can name URLs the server will fetch or call: IdP and agent JWKS URLs, SPIFFE bundle URLs, upstreams, notifier webhooks, export sinks. With C1 and a team owning its directory, that is a way to make the attenuo host reach its own network (A10). `[tenancy] egress_allow` lists the hosts or CIDR ranges tenant URLs may use. It is required when tenancy is on, and every tenant URL is checked against it at load and again after DNS resolution at connect. At connect, an address a listed host name resolves to is kept when it is inside a listed range or is a public address (not loopback, private, link-local, CGNAT, documentation, multicast or another reserved range, judging an IPv6 address that carries an IPv4 one by that address); a literal IP needs a listed range. So a listed name that is rebound to an internal address is refused unless the operator listed that range.

**Disabling.** `enabled = false` in a `tenant.toml` makes every route of the tenant answer as an unknown tenant, stops its notifiers and exports, and keeps its state. Deleting a tenant's data is a later item (section 11).

### 3. The tenant in every request path

**W1: a path prefix.** Tenant routes are under `/t/{tenant}/`. The default tenant keeps its routes without a prefix, and only those: `/t/default/` answers `404 tenant_unknown`, so every resource has exactly one URL and a token bound to a resource (RFC 8707) has one canonical form. A middleware reads the name, looks it up in the tenant registry snapshot, and puts a `TenantCtx` (the tenant's keys, policy, clients, IdPs, scoped store handle and limits) into the request. An unknown or disabled tenant is `404` with code `tenant_unknown`, before any credential is read. W2 (host per tenant) needs a certificate and DNS name per tenant; it can be added later as a mapping from host to tenant. W3 (tenant from the token only) does not work for requests that carry no token yet (`POST /token` at hop 0, discovery, JWKS).

| Path | Today | With tenancy |
|---|---|---|
| `POST /token`, `POST /token/renew` | one issuer, `[[agents]]`, `[[idps]]`, `[[root_grants]]`, `[[actor_trust]]` | `/t/{tenant}/token`: the tenant's lists only. The token's `iss` is the tenant's issuer and it is signed by the tenant's key |
| `/mcp/{server}` | one `[[upstreams]]` list | `/t/{tenant}/mcp/{server}`: the tenant's upstreams; the token must verify under the tenant's verifier |
| `/access/v1/*` (AuthZEN) | `[[peps]]`, unsigned chains checked against issued leases | `/t/{tenant}/access/v1/*`: the tenant's PEPs; every lease of an unsigned chain is looked up in the tenant only |
| `/approvals/{id}` | approval by id; ID token from `[[idps]]` | `/t/{tenant}/approvals/{id}`: the approval is looked up in the tenant only; the ID token must come from the tenant's IdPs |
| `/.well-known/jwks.json` | the issuer's keys | `/t/{tenant}/.well-known/jwks.json`: the tenant's keys only |
| OAuth and AuthZEN discovery | one document each | per tenant, at the RFC 8414 and RFC 9728 paths with the tenant path inserted after `/.well-known/...` |
| `[[ext_authz]]` | global entries | entries in a tenant's file decide for that tenant |
| `/admin/*` | every admin route | the default tenant's routes and the platform routes, as today; tenant admin routes at `/t/{tenant}/admin/*` |

**Tokens (K2).** Each tenant has its own issuer URL, `{public_url}/t/{tenant}`, and its own key. The default tenant keeps `[issuer] issuer` and its key. Because `iss` differs and the key differs, a token of tenant A fails at B's verifier twice over (`verifier.rs` line 252 and the signature), and an external PEP that trusts only B's JWKS cannot be fooled by A's tokens even if it forgets to check anything else. No new claim is added: the issuer names the tenant. Approval tokens follow the same rule. K1 (one key, tenant in a claim) is simpler to run, but a single missed claim check anywhere, in attenuo or in a PEP, would let A's token act in B.

Tenant keys are files under `[tenancy] keys_directory`, one subdirectory per tenant, made at first start if missing (as `private_key_pem_path` is today), or one Vault Transit key per tenant, named by the platform's `key_prefix` and the tenant name (section 2). Rotation and reload are per tenant (`POST /t/{tenant}/admin/keys/reload`). The DPoP nonce key and the subject digest key stay platform-wide: neither is published, and a nonce from A used at B gains nothing. Subject digests in platform logs are then the same for one subject across tenants; platform logs are platform-only.

**Agents, PEPs and IdPs.** Ids are per tenant. Two tenants may both have an agent called `coder`. Every lookup goes through the tenant's lists, and every rate-limit and store key includes the tenant. One IdP issuer may be trusted by several tenants, each with its own `[[idps]]` entry, since intake happens at the tenant's own `/token`.

**ID-JAG.** The ID-JAG's `aud` must be the tenant's issuer URL, so the IdP names the tenant it grants for. That is what the draft expects from an authorization server per tenant. The existing `[[idps]] tenant` check (the IdP's own tenant claim) is kept and unrelated.

**Actor trust.** `[[actor_trust]]` entries are per tenant. A SPIFFE trust domain may appear in several tenants; each maps subjects to its own agents.

**MCP sessions and resources.** The proxy's session table is per tenant. The RFC 8707 canonical URL of a tenant's MCP endpoint includes the `/t/{tenant}` prefix, so a token bound to A's resource cannot be used at B's.

**Naming in Cedar.** To avoid the clash with the existing `originating_user.attributes.tenant`, the attenuo tenant is exposed to policies as `context.attenuo_tenant` (a string). The docs will say plainly that the two differ.

### 4. Admin operators and roles

**Scope.** `AdminIdentity` gains a scope: `platform` or `tenant(<name>)`. The three roles keep their meaning inside a scope.

| Credential | Tenancy off (today) | Tenancy on |
|---|---|---|
| `[admin] token` | every route | platform `admin` and default tenant `admin` (the break-glass credential) |
| `[[admin.operators]]` entry | its role on every route | must say `scope = "platform"` or `tenant = "<name>"`; an entry with neither is refused at start, so nobody keeps platform rights by accident |
| `[[operators]]` in a `tenant.toml` | not possible | that tenant only; the file cannot name another scope |
| Console SSO session | not possible | the scopes and roles its claims map to (section 9) |

**Routes.** Each entry of `ROUTE_ROLES` gains a scope kind, `tenant` or `platform`. Tenant routes are mounted twice from one router: without a prefix for the default tenant, and under `/t/{tenant}/admin/`. `require_admin` then checks that the identity's scope covers the tenant of the path. A tenant credential on another tenant's path gets `404 tenant_unknown`, the same answer as a tenant that does not exist. Platform routes: `GET /admin/tenants`, `POST /admin/tenants/reload`, `POST /admin/tenants/{tenant}/access`, `POST /admin/guard/reload`, `/admin/tls/reload`, `/admin/cluster`, the platform chain's audit routes under `/admin/platform/audit/*`, and console session revocation. A route with no entry still needs the highest role, now in the platform scope (fail closed).

**Subjects.** Static operators keep `urn:attenuo:admin:<name>` in the default tenant and the platform. A tenant operator is `urn:attenuo:admin:t:<tenant>:<name>`. An SSO operator is `urn:attenuo:admin:oidc:<digest>`, where the digest is the first 32 hex characters of the SHA-256 of the IdP issuer and `sub`; the record also carries the issuer, `sub` and display name.

### 5. Policy

**P2.** Each tenant has its own engine, built from its own policy file, base schema, user attributes and tool catalog, and swapped by its own reload. A reload in one tenant never touches another.

**The platform guard.** `[tenancy] guard_policies` names one Cedar file that applies to every tenant. The rules:

1. It may hold only `forbid` policies. A `permit` is refused at load: the guard can only take away.
2. `@obligation("approval")` is refused in the guard. A guard forbid is always a hard deny.
3. It is evaluated apart from the tenant's set, with the same request. A call is allowed only when the tenant's set allows it and no guard forbid applies. A guard evaluation error denies (`policy_error`), as today.
4. Its policy ids are recorded with the prefix `platform:` so a tenant can see which guard rule denied its call. The text of the guard is readable by every tenant admin (`GET /t/{tenant}/admin/policies` shows it), because a tenant must be able to understand a denial.
5. It is validated against each tenant's schema when either is loaded. A guard that does not validate against a tenant's schema stops that tenant from loading (it keeps its old engine on reload, and does not start on a fresh start), and the platform admin is told which tenant failed.

P1 (one shared set with `context.attenuo_tenant` conditions) was rejected: one tenant's permit, written carelessly, could match another tenant's calls.

Policy size is bounded per tenant (`[tenancy] max_policy_bytes`, default 1 MiB), so one tenant cannot make every reload slow.

### 6. The audit log

This is the hardest part. The log is the evidence attenuo exists to keep, and each option changes what a tenant can prove.

**Owner decision 3: the chain layout.** Recommended: **A2, one chain per tenant**.

| | A1: one chain, tenant field | A2: one chain per tenant | A3: chain per tenant, one signed tree of heads |
|---|---|---|---|
| Verification by a tenant | Needs the hash of every entry in the chain, its own and others'. It learns how many records other tenants wrote, and when | Exactly today's verify, on its own chain and its own JWKS. Learns nothing of others | Its chain, plus a tree path per checkpoint. Learns the number of tenants |
| Signatures | As today | One per boundary per chain, one per timer tick per chain that moved | One per round for all chains |
| Unsigned tail (tamper bound) | As today: `every + 2 x min(64, every) - 1` | That bound per chain; the store as a whole can hold N times it | Per chain, bounded by the round |
| Retention and prune | One prune for everyone; a tenant cannot keep less or more | Per tenant, within platform limits | Per tenant |
| Removing a tenant | Impossible without pruning every tenant up to its last record | Its chain can be closed, archived and removed | Same as A2 |
| Rollback detection | One reference, as today | One reference per chain | One reference |
| Platform access visible to the tenant | Only if the tenant reads records it may not otherwise see | Yes, the `platform.access` record is in its own chain | Yes |
| Storage change | Add a column | New tables for tenant chains; default chain untouched | Same as A2, plus a tree format |
| New formats | A record field | A record field, a checkpoint version | A record field, a checkpoint version, a tree proof format |

A1 is the cheapest, but it fails the driver "verify without seeing anyone else's": a hash chain can only be checked link by link, so a tenant needs every neighbour's hash. A3 saves signatures, but it adds a new signed format and proof code to review, and the saving matters only with an external signer and many busy tenants. A2 reuses every piece that exists, per chain.

**How A2 works.**

1. **Chains.** One chain per tenant, and one `platform` chain for platform actions (tenant reloads, guard reloads, TLS and cluster events, `platform.access`). With tenancy off there is no platform chain, and platform records stay in the default chain as today.
2. **The default chain is the existing chain.** It keeps its table (`audit`), its `seq` numbers, its genesis, its checkpoint format and its key. Nothing in it is rewritten.
3. **Other chains** live in new tables: `tenant_audit (tenant, seq, ...)`, `tenant_checkpoints (tenant, seq, ...)`, `tenant_audit_anchors (tenant, through_seq, ...)` and, on Postgres, `tenant_audit_heads (tenant, seq, entry_hash, epoch, ...)`. The columns are those of today's tables. The chain engine takes a chain reference (`Default` or `Tenant(name)`) and picks one of two fixed table sets; no table name is ever built from input.
4. **Binding a chain to its tenant.** A new chain starts from `sha256("attenuo-genesis-v2", tenant)` instead of the fixed `GENESIS_HASH`, so a chain cannot be relabelled from its first entry. Its records carry a `tenant` field (left out for the default tenant, so its records stay byte-identical). Its checkpoints and anchors sign a version 2 payload that names the chain: `("attenuo-checkpoint-v2", tenant, seq, head_hash, at, kid)`. Verifiers refuse a version 1 checkpoint for a tenant chain and a version 2 checkpoint for the default chain.
5. **Signing keys.** A tenant's checkpoints and anchors are signed with that tenant's key, so the tenant verifies them with its own JWKS. The platform chain is signed with the `[issuer]` key.
6. **Appending.** One writer, as today. A batch may hold records of several chains; it moves each chain's head in the same transaction. The writer builds batches round-robin across tenants, and each tenant has a cap on records waiting in the queue (section 8).
7. **The signer.** One signer thread, as ADR-0037 section 6. It derives what is owed per chain from the store and serves owed chains in round-robin order, so a busy tenant does not starve the others' checkpoints.
8. **The bound.** ADR-0037's bound applies to each chain. A down signer stops each chain's ordinary records at `every + min(64, every)` unsigned entries. The store as a whole can then hold up to N times the per-chain tamper bound. This is the main cost of A2, and the threat model will state it.
9. **Checkpoint sink.** Each chain's checkpoints go to the sink under a prefix per chain (`<prefix>/<tenant>/`). Delivery state (`checkpoint_deliveries`) gains the chain.
10. **Rollback detection.** The reference of ADR-0037 section 7 becomes one per chain: the newest acknowledged checkpoint of that chain, read back from the sink. At start and takeover the leader reads N references. A chain with no delivered checkpoint yet has no reference, as a new deployment today. A rollback of one chain while the others stay is detected by that chain's check.
11. **Leader fence.** Unchanged. The epoch row stays global, every write still takes it `FOR SHARE`, and the Postgres chain trigger checks each row's epoch against it, per chain.
12. **Export.** `[[audit.export]]` entries in a `tenant.toml` stream that tenant's chain only; their cursors are keyed by `(sink, tenant)`. Platform export entries stream the platform chain.
13. **Prune.** Per chain, with a prune record and anchor in that chain. A tenant's `[audit.retention]` may only be stricter than the platform's floor.
14. **Verification by a tenant.** `GET /t/{tenant}/admin/audit/verify` and `attenuo audit verify --tenant <name>` with the tenant's JWKS. The tenant sees only its own rows.
15. **Imported chains.** A chain imported from another deployment (section 7) keeps its original genesis and version 1 checkpoints up to the import point. `chain_meta (tenant, genesis_version, v2_from_seq)` says how to verify it.

### 7. Storage

**Columns.** Every lease-store table gets `tenant TEXT NOT NULL DEFAULT 'default'`. On SQLite and on Postgres 11 and later, adding a column with a constant default does not rewrite the table, so the upgrade is fast on a large store. Existing rows become the default tenant's without a copy.

**Keys.**

- Tables keyed by a UUID the server made (leases, approvals, bindings, subjects, resources, `cnf`, run labels, spans, hop limits, budget counters and charges) keep their keys. Every statement adds `AND tenant = ?`.
- `lease_sessions` is rebuilt with `(tenant, session, server)` as its key. It is pruned and small.
- `user_windows` keeps its key, but the HMAC input becomes `[tenant, issuer, subject]` for tenants other than the default. The default keeps `[issuer, subject]`, so its existing windows keep counting.
- `used_credentials` keeps a global key on purpose: a credential is used once anywhere. Its count for capacity becomes per tenant (section 8).
- `notice_outbox` gets the tenant; its prefixes become per tenant.
- The audit tables are as in section 6.

**One way into the store.** Request handlers never see the raw store. They get a tenant-scoped handle from `TenantCtx`, which binds the tenant to every call. Only platform jobs (signer, writer, maintenance, prune, export, takeover) hold the unscoped store, and they name the tenant on each call. A test checks that no request handler reaches the unscoped store.

**Selectors.** A revocation by user, chain or session (`revoke_selected`) is always scoped to one tenant. A platform-wide revocation does not exist in v1.

**R2: row-level security on Postgres.** Every tenant table gets a policy that allows a row only when its `tenant` equals `current_setting('attenuo.tenant', true)`, or when `current_setting('attenuo.scope', true) = 'platform'`. The scoped handle sets both with `SET LOCAL` as the first statement after the fence. A missing setting matches no row, so a forgotten `SET LOCAL` fails closed. The trigger functions that run as the schema owner (`SECURITY DEFINER`, `triggers.sql` line 83) are reviewed so that none returns another tenant's rows to the caller.

One exception: `used_credentials` gets the `tenant` column (schema 16) but no row-level security. Its key is global (above): a tenant's request must meet a marker another tenant's request recorded, or one credential could be used once per tenant, and it must overwrite an expired marker of another tenant and count the whole table against the store's capacity. A policy that hid other tenants' rows would break all three. The column only labels each marker for its tenant's count (section 8) and never filters whether a credential was used. The key is a SHA-256 of the credential, so no tenant reads another's credentials from it.

Be clear about what R2 buys. The runtime login can still set `attenuo.scope = 'platform'`, so R2 does not protect against a compromised server. It catches the most likely bug: a statement whose `WHERE` forgot the tenant. A separate login for platform jobs was considered; it holds no more than one process already holds both, as ADR-0037 found for the prune role. SQLite has no row-level security; there, the scoped handle and the tests are the only line.

**Triggers.** The Postgres audit triggers of ADR-0037 section 8 are made for the tenant tables too, from one template with two fixed table sets. The head trigger checks each tenant head separately. SQLite gets the matching guards.

**Migration from a single-tenant store.** Nothing to do. The schema migration adds the columns and the empty tenant tables; existing data is the default tenant. Turning tenancy on is a config change plus one offline command, `attenuo store enable-tenancy`, which starts the platform chain and appends a `tenancy.enable` record to the default chain naming the platform chain's genesis. It is a one-way step: the record format gate (ADR-0037 section 9) is raised, so an older binary does not start.

**Import tool.** `attenuo tenant import --from <store> --as <tenant>` copies a whole single-tenant deployment into a new tenant of this one: its chain into the tenant tables, as stored (nothing re-hashed or re-signed), and its leases, approvals, counters, windows and outbox with the tenant set. It refuses a UUID that already exists, runs offline with a dry run, and verifies the source chain first, as `store import` does (ADR-0037 section 12). The source's issuer key becomes the tenant's key or a retired verifying key, so its tokens and checkpoints keep verifying. This is the path for teams that run one deployment each today.

### 8. Limits and fairness

| Resource | Today | With tenancy |
|---|---|---|
| Requests in flight | one semaphore, `[limits] max_in_flight` | the global cap, plus a per-tenant cap (default half the global one) taken first |
| Rate limits (`/token`, `/mcp`, action search) | one table per kind; `table_full` refuses new keys for everyone | one table per kind per tenant, each with `rate_limit_max_keys`; a full table refuses only its tenant |
| Replay markers | one capacity; full answers `503` to everyone | global key, capacity counted per tenant; a full tenant is refused alone |
| Audit writer queue | one queue | a cap on queued records per tenant (`audit_busy`, `503`) and round-robin batches |
| Unsigned entries | one bound | one bound per chain (section 6) |
| Run limits and approvals | per token and per run | unchanged; per run is already per tenant |
| Per-user windows | keyed by issuer and subject | keyed with the tenant (section 7) |
| Live leases, pending approvals | not capped by owner | per-tenant caps (`max_live_leases`, `max_pending_approvals`), refused with `tenant_quota_exceeded` |
| Policy size | not capped | per tenant (section 5) |
| Metrics | no tenant label | a `tenant` label on decision, refusal and limit counters, only when tenancy is on |

The platform sets every cap in `[tenancy]` and may lower or raise them per tenant in the platform config. A tenant's own file may only lower its caps. Denial of service stays out of scope as a security property (threat model), but one tenant must not be able to refuse the others through a shared table, and each row above is tested for that.

### 9. Console SSO

**L1: OIDC authorization code with PKCE, and a server session.** L2 (tokens in the browser) would put a bearer back into page memory, which the console design wants to leave behind once SSO exists. L3 (SAML) is a non-goal: most IdPs offer OIDC, and those that speak only SAML can be bridged.

**Config.** In the platform config:

```toml
[admin_ui.oidc]
issuer = "https://idp.example.com"
client_id = "attenuo-console"
client_secret_file = "/run/secrets/console-oidc"   # or client_key_path for private_key_jwt
redirect_uri = "https://console.example.com/admin/ui/callback"
scopes = ["openid", "profile", "groups"]
session_idle_minutes = 15
session_max_hours = 8
step_up_max_age_seconds = 300
allow_token_login = true

[[admin_ui.oidc.roles]]
claim = "groups"
value = "attenuo-platform-admins"
scope = "platform"
role = "admin"
```

A tenant's own `tenant.toml` maps groups to roles in that tenant only, with `[[console_roles]]` entries of the same shape and no `scope` key. So a team decides who administers its tenant, and cannot grant anything elsewhere.

**Login.**

1. The page has no session: it shows "Sign in". The button navigates to `/admin/ui/login`.
2. The server makes `state`, `nonce` and a PKCE verifier (32 random bytes each), stores them server-side for 10 minutes keyed by `state`, sets a `__Host-attenuo-login` cookie (`HttpOnly; Secure; SameSite=Lax; Path=/`) that binds the browser to that `state`, and redirects to the IdP with `code_challenge_method=S256`.
3. The IdP redirects to `/admin/ui/callback`. The server checks that `state` is stored and matches the login cookie, then redeems the code at the token endpoint with the verifier and its client credentials.
4. It checks the ID token: signature through the IdP's JWKS (the existing `idp/jwks.rs` cache), `iss`, `aud` equal to `client_id`, `azp` if present, `nonce`, `exp` and `iat`. It reads `sub`, `auth_time`, `acr` and the mapped claims.
5. It maps claims to scopes and roles. No role at all: `403`, no session.
6. It makes a session: 32 random bytes in a `__Host-attenuo-session` cookie (`HttpOnly; Secure; SameSite=Strict; Path=/`). The store keeps only its SHA-256. It deletes the login state and redirects to `/admin/ui/`.

**Sessions.** One table, `console_sessions (id_sha256, issuer, subject, display, claims, roles, csrf_sha256, auth_time, created_at, last_seen, expires_at)`, in the store, so a session survives a failover and can be revoked. Idle timeout 15 minutes (the console's current timeout), absolute lifetime 8 hours. `last_seen` is written at most once a minute. The mapped claims are kept so that a reload of the role mappings recomputes every session's roles at once; a removed mapping takes effect without waiting for the session to end.

**Where the cookie works.** Only on the console listener. The main and admin listeners never read cookies, so the CLI and automation keep their static bearer tokens, and a cookie cannot authenticate a request anywhere else. A browser still sends the cookie to the main listener when it is on the same host, so the main listener must also never pass a `Cookie` header on to an upstream, and a test pins that.

**CSRF.** Cookies are scoped by host, not by port. The main listener on the same host, which serves upstream content (`admin_ui.rs` lines 4 to 7), is the same site as the console, so `SameSite=Strict` does not stop a script there from sending a request with the cookie. Every request that is not a `GET` must therefore have:

1. an `Origin` header equal to the console's own origin (from `redirect_uri`);
2. an `X-Attenuo-CSRF` header equal to the session's CSRF token, which `GET /admin/whoami` returns. A custom header makes the browser send a preflight; the console sends no CORS headers, so a request from any other origin never leaves the browser;
3. `Content-Type: application/json`, as the console listener already requires.

**Transport.** `Secure` cookies need HTTPS, except on `localhost` in current browsers. The console listener is plain HTTP today. So SSO is refused at start unless the console listener is on loopback (reached over a tunnel), has its own TLS (`[admin_ui.tls]`, new), or sits behind a TLS proxy that `redirect_uri` names.

**Step-up.** These actions need a recent login: policy, guard, operators, agents and keys reloads; TLS reload; budget refunds; audit prune; tenant reload; `platform.access`; revocation by selector. When the session's `auth_time` is older than `step_up_max_age_seconds`, the route answers `401 step_up_required`. The console sends the operator back to the IdP with `prompt=login` and `max_age=0`, and the callback updates `auth_time` of the same session, only when the new ID token has the same issuer and `sub` as that session; any other identity is refused and the session is left as it was. An optional `step_up_acr` requires a stronger `acr`. An IdP that sends no `auth_time` cannot do step-up; then those actions are refused for SSO sessions and stay available through the CLI. Revoking one lease and declining an approval need no recent login: they are routine and defensive. Granting an approval, an operator's override of a held action, needs one: the approval route checks it once it has read the decision, with the same rule and the same `401 step_up_required` answer.

**Logout.** `POST /admin/ui/logout` (CSRF rules apply) deletes the session, clears the cookie, and sends the browser to the IdP's `end_session_endpoint` with `client_id` and `post_logout_redirect_uri` when the IdP advertises one. A platform admin can end every session of a subject (`POST /admin/console/sessions/revoke`). Back-channel logout from the IdP is a later item.

**Break-glass.** `[admin] token` and the static operators keep working on the console's token form while `allow_token_login = true`, which is the default, so the console stays usable when the IdP is down. With SSO configured, each token login is logged as a warning and counted (`console_token_logins_total`). Operators who want SSO only set it to `false` and keep the token for the CLI.

**What stays static.** Static tokens remain the way for scripts, CI and the CLI. No route needs SSO.

**Update of 2026-12-26.** A sign-in in progress is no longer kept in the store. The login cookie holds it, sealed, and the callback writes the mark that it was used together with the session ([ADR-0050](0050-console-sign-in-without-a-stored-start.md)). Sessions are kept as above.

### 10. Backward compatibility

With `[tenancy]` absent or `enabled = false`, and `[admin_ui.oidc]` absent:

- the config file, routes, token claims, JWKS, discovery documents, error codes and metrics are unchanged;
- the chain, its records, its checkpoints and its genesis are byte for byte as today;
- operators keep their roles on every route;
- the console logs in with a token and stores nothing.

What changes for everyone, without being BREAKING: the schema migration adds the `tenant` columns and empty tenant tables; an older binary then refuses the store (`SchemaTooNew`), as with any migration. `lease_sessions` is rebuilt, which takes time in proportion to its rows.

**BREAKING changes that could not be avoided.** All of them happen only when the operator turns a feature on:

1. Turning tenancy on is one-way: `attenuo store enable-tenancy` raises the record format gate, and older binaries do not start.
2. With tenancy on, every `[[admin.operators]]` entry must have `scope` or `tenant`.
3. With tenancy on, `[admin] token` can no longer read a tenant other than the default without `platform.access`.
4. With tenancy on, platform records (key, TLS, cluster and tenant events) go to the platform chain, not the default chain.
5. With tenancy on, tenant chains use a new genesis, a `tenant` record field and version 2 checkpoints. An older `attenuo audit verify` cannot verify them.
6. With tenancy on, metrics gain a `tenant` label, so existing dashboard queries need it.
7. With `[admin_ui.oidc]` set, the console sets cookies, which the console design said it never does. The console smoke test changes for that mode.

### 11. Out of scope

- Hosted billing, metering for invoices and self-service sign-up.
- Per-tenant encryption keys for data at rest. That is the next roadmap item, and it builds on the tenant column and per-tenant chains decided here.
- Active-active (ADR-0037 section 16).
- Tenants in the database (C2), and host-based tenant routing (W2), as later options.
- Deleting a tenant's data. v1 can disable a tenant. Deletion (close the chain, ship a final checkpoint, archive, then remove rows under a platform anchor) is a later ADR.
- SAML, SCIM provisioning and IdP back-channel logout.
- A platform-wide revocation across tenants.

### 12. Open questions and risks

Open questions, with defaults:

1. **The per-tenant in-flight share.** Default: half the global cap. A deployment with two tenants may want more.
2. **Whether `allow_token_login` defaults to `true` once SSO is on.** Default: yes, so break-glass works; the guide says to turn it off when another break-glass path exists.
3. **A shared upstream catalogue** that the platform offers to every tenant. Default: no; each tenant lists its own upstreams.

Risks:

- A store statement that forgets the tenant. Mitigated by the scoped handle, R2 on Postgres, a cross-tenant case for every store method in the conformance suite, and mutation checks (plan, section 3).
- N times the tamper bound across the store while a signer is down.
- N rollback references to read at takeover.
- Tenant files that name internal URLs or files outside their directory (A10). Mitigated by `egress_allow` and the path rule of section 2.
- A larger code surface in `require_admin` and the console, where a mistake is a privilege escalation. Each lands with its own security review.
- A tenant name used again. Rows are kept by tenant name, not by an id of each time a tenant was added: a tenant removed and later added again under the same name takes over the notices left open in the outbox and the export cursors of its sinks, and sends them to its own receivers. The rule for operators: never give a removed tenant's name to another party; before adding a name again, let the old tenant's notices and records be delivered while it is still served. A guard (refuse a name whose rows remain without an explicit flag) is owed; a full id per incarnation is not planned.

### Consequences

- Good, because many teams can share one deployment, one database and one on-call, and keep their own keys, policies and logs.
- Good, because a tenant can verify its own chain with its own JWKS and sees when the platform acted inside it.
- Good, because a single-tenant deployment changes nothing until it opts in.
- Bad, because isolation in one process rests on code and tests, and on SQLite there is no second line in the database.
- Bad, because a down signer can leave N unsigned tails, and takeover reads N references.
- Bad, because the console gains cookies, sessions and an OIDC client, which are new attack surface.

### Confirmation

The conformance suite with a second tenant on all three backends and a cross-tenant negative case for every store method; a route-by-route cross-tenant suite at the HTTP level; the hand-made mutations of the plan, each caught by a named test; the default chain checked byte for byte against a golden log before and after the migration; a browser test of the SSO login, CSRF refusals from the main listener's origin, step-up and logout against a local IdP.

### Update 2026-12-09: PR 16 as built

Section 9 says a tenant's `[[console_roles]]` give roles "in that tenant only", so a team "cannot grant anything elsewhere". That holds for roles, but a tenant's entries also decide who gets a console session at all: an account whose claims match only a tenant's entry is admitted, with a session row on the platform's server and a role in that tenant alone. PR 16 limits that admission as follows; the plan's PR 16 lists it under its deviations.

- The platform lists the claims a tenant may map, in `[admin_ui.oidc] tenant_claims` (empty by default, so no tenant's entry admits anyone until the platform lists a claim). A tenant whose entries read another claim is still served, and none of its entries gives a role; `GET /admin/tenants` shows why. The claims about the provider or the token (`iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `nonce`, `azp`, `auth_time`, `acr`, `amr`, `at_hash`, `c_hash`, `s_hash`, `sid`) cannot be listed.
- Sessions whose roles all come from tenants' entries may hold at most seven eighths of the session table; the rest is kept for sign-ins with a role from the platform's own entries (`scope = "platform"` or `tenant = "default"`), so one tenant's broad mapping cannot lock the platform's administrators out.

## Pros and Cons of the Options

- **M1** one fence, one migration, one pool, cheap tenants; isolation is in code. **M2** a forgotten filter fails safely; one pool, fence and migration run per tenant, shared roles anyway. **M3** full isolation; one deployment per team, as today.
- **C1** matches today's reloads, digests and takeover, and Git; tenant admins need the platform or a repo to change files. **C2** self-service; config in the database, which ADR-0037 kept out.
- **W1** one name and one certificate; longer URLs. **W2** clean URLs; a certificate and DNS name per tenant. **W3** no URL change; does not work before a token exists.
- **K1** one key to manage; one missed claim check crosses tenants. **K2** isolation by signature and `iss`; one key per tenant to back up and rotate.
- **P1** one file; a careless permit crosses tenants. **P2** tenants cannot touch each other's rules; the guard needs its own validation per tenant.
- **A1** cheapest; a tenant must see others' hashes to verify, and cannot be removed alone. **A2** today's verify per chain; N signatures and N tamper bounds. **A3** one signature per round; a new signed format and proofs.
- **R1** one code path; nothing catches a forgotten filter. **R2** catches it on Postgres; a `SET LOCAL` per transaction and policies to review.
- **L1** no bearer in the browser; cookies bring CSRF, handled as section 9 says. **L2** no cookies; a bearer in page memory. **L3** some enterprises ask for it; more code, and OIDC bridges exist.

## More Information

Related: [ADR-0008](0008-admin-console.md), [ADR-0013](0013-admin-api-listener.md), [ADR-0015](0015-audit-retention.md), [ADR-0016](0016-admin-operators.md), [ADR-0032](0032-resource-indicators.md), [ADR-0035](0035-external-signer.md), [ADR-0036](0036-audit-export-to-siem.md), [ADR-0037](0037-postgres-and-high-availability.md), [ADR-0038](0038-single-writer-latch.md), [admin console design](../design/admin-console.md), [multi-tenancy plan](../design/multi-tenancy-plan.md).

### Amendment 2026-12-25: as built at the step that turns tenancy on

A server can now start with `[tenancy] enabled = true`, on a store that `attenuo store enable-tenancy` marked. Multi-tenancy is experimental, off unless configured, on main and not in a release. This section says where the build differs from the text above. Where the two differ, this section is right.

**Accepted by the owner on 2026-12-22: what `tenant import` keeps.** It replaces the paragraph "Import tool" of section 7 ([tenancy design](../design/tenancy-enable-and-import.md), decision D11 and section 8).

`attenuo tenant import` moves a single-tenant deployment's history, not its live state. The source must hold no live lease and no pending approval. Its chain, checkpoints, anchors, export cursors, open notices and the history of its leases, approvals and budget counters are copied with the tenant set. Per-user windows, span indexes, replay markers and MCP sessions are not, since they are keyed to the source store. The source's public keys are kept with the import and verify the imported part of the chain only. They never verify a token, never sign, and are never published. The tenant signs with a new key of its own. Tokens issued by the source do not verify at the tenant, because their issuer differs: agents must get new tokens from the tenant's token endpoint. The first record of the tenant's own chain after the import is a `tenant.import` record, also written in the platform chain, naming the source's head, digest, keys and the operator.

**Not decided by the owner yet.** For the points below the design documents record a reason, and for some a question to the owner with a recommendation. They record no decision of the owner.

Keys, chains and records:

1. **The platform chain has a key of its own.** Section 6 point 5 names the `[issuer]` key. The build uses `<keys_directory>/platform/signing.pem` or a pinned Vault key, because the store refuses one key on two chains ([tenancy design](../design/tenancy-enable-and-import.md), D2 and question Q1).
2. **The default tenant's keys reload stays in the default chain.** Section 10 item 4 sends key records to the platform chain. The reload and the prune of the default chain belong to the default tenant's operators; the platform chain's key has a reload of its own (D4, D5, Q5).
3. **`store enable-tenancy` writes a marker, not the records.** Section 7 has the command start the platform chain. The command raises the record format gate and marks the store, and the first server that leads writes the two records. Each chain's record names the other chain (D3, D6). A takeover that changes one of the default tenant's sets also says so in the default chain (D17).
4. **A store that tenancy was turned on for must run with tenancy on.** The text above does not say it. A server without `[tenancy]` refuses such a store, and a server with it refuses a store that is not marked (D8, Q3, section 4.10).
5. **The platform chain has no export sink.** Section 6 point 12 says that the platform's export entries stream the platform chain. They stream the default chain, as before. The platform chain is read through its own routes (D9, section 3.15).
6. **Only the default chain is pruned.** Section 6 point 13 and section 2 give a tenant an `[audit.retention]`. The build refuses that section in a tenant's file, and prunes neither a tenant's chain nor the platform chain (D10, section 3.15).
7. **`chain_meta` has a third column, `base_seq`.** Section 6 point 15 has two. A pruned source starts above an anchor, and the column says where its first row is (D12, section 4.1).

Imports and names:

8. **An import that does not agree holds the tenant.** The design first refused the start. In the build that tenant gets no keys and no routes, the cause is logged, and the server and the other tenants go on (section 4.10 rule 9, section 4.2).
9. **A Postgres store cannot be the source of an import.** Section 7 says `--from <store>`. The source is a SQLite file (section 4.2, Q4).
10. **A tenant's name can be retired.** Section 12 owes a guard against using a name again. The store keeps every name it served, a platform admin retires a name, and a retired name is not served again without a confirmation (D13, section 4.4).

Tenants' files, policies and operators:

11. **A tenant's `policies_path` must be a file of its own.** A tenant whose policy file is also its `tenant.toml`, or the file of another path it names, is refused ([multi-tenancy plan](../design/multi-tenancy-plan.md#pr-9-per-tenant-policy-sets-and-the-platform-guard-security-review), PR 9).
12. **Reloads.** Section 2 gives each tenant reload routes for its policy, agents, keys and operators. A tenant has them for its policy and its keys. Its agents and operators change with the platform's tenants reload. Policy reloads of different tenants run side by side, one for each processor core, eight at most and one for each tenant (plan, PR 9).
13. **A guard that does not fit a tenant stops that tenant.** Section 5 point 5 has the tenant keep its old engine when the guard is reloaded. In the build the new guard is in force at once, and the tenant is not served until its files or the guard fit (plan, PR 9).
14. **`[[admin.operators]] tenant` takes `"default"` only.** Section 4 allows any tenant's name. The operators of another tenant are in its `tenant.toml`. The operators reload is a platform route (plan, PR 10).

Limits:

15. **Default shares.** Section 8 gives a tenant half of the global in-flight cap. The build keeps one eighth of each shared limit for the default tenant and the platform, and divides the rest by the number of tenants served. The default tenant has no share and no caps of its own. A full audit queue is answered `overloaded`, not `audit_busy` (plan, PR 11).
16. **A tenant's admin calls have one share for every listener.** It has 4 to 16 places, counted together on the main listener, `[admin] listen` and the console. The text above does not say it (plan, PR 11).
17. **A tenant's revokes have places of their own.** Two for each tenant, one set for every listener, taken once the caller is let in; a revoke that finds both in use takes a place of the admin share. The text above does not say it (plan, PR 11).
18. **Few revokes wait while a tenant's state is built.** The caller is not known yet, so the two kept places do not serve then. Each tenant then has other places for them: a quarter of the tenants' total, at least 1 and at most 8, on all listeners together. One more is answered `overloaded`. The text above does not say it (plan, PR 11).
19. **Those waiting places are places of the requests in flight.** On the main listener a request that waits there also holds, from its arrival, a place of the tenants' total and of the global in-flight cap. On `[admin] listen` and the console it holds neither. The text above does not say it (plan, PR 11).

Availability:

20. **No node leads without the platform key.** A node that cannot read it does not start or take over, so a cluster in which no node can read it has no leader. The text above does not say it (section 3.3, Q6).
21. **A few records are held to no bound of unsigned entries.** Section 6 point 8 stops each chain's ordinary records at the bound when its signer is down. The default chain's record of turning tenancy on is written whatever the tail, and so are, in a tenant's own chain, the `allow` of `tenant.retired`, the `deny` that corrects it when the retire was not made, and the `allow` of `tenant.name_reused`. Their chain can have no signer when they are due: a takeover writes the first before the new leader's keys are in force, a disabled tenant's chain has no keys, and a retired name's chain gets its keys after the record of its reuse. Held to the bound, the first left a cluster with no leader, the second a tenant that could not be retired, and the last a name that could not be served again. Each adds one entry to the tail (sections 3.4 and 4.4).

Single-use credentials:

22. **The marker of a used client assertion names its tenant.** Section 7 says that every key of `used_credentials` is global. The key of a client assertion (`private_key_jwt`) now holds the tenant, for every tenant but the default, whose key is as before. So clients with the same id in two tenants can send the same `jti`. An assertion is still valid at one tenant only, because its `aud` is the issuer URL of one tenant, and there it is used once for each list of clients, as before ([ADR-0017](0017-private-key-jwt.md)). To keep that true for the default tenant, a start with tenancy on refuses an `[issuer] issuer` that is `<public_url>/t` or lies under it. Point 25 has the keys of the other credentials.

A request and the tenant's state:

24. **A request commits only on the state in force.** A request is checked on the tenant's state it found, and section 8 does not say what a reload does to it. The server now asks again whether that state is still the one in force: when the body has been read, on every tenant route that reads one, and right before it issues or renews a token or decides an approval. If not, the answer is `503` `tenant_changed` (an AuthZEN evaluation answers `decision: false` with that reason), or `404` `tenant_unknown` for a tenant that is served no more, and nothing is issued, changed or decided. The proofs of the request itself (a client assertion, a DPoP proof, an approver's ID token) may be used up by then. The last check and the commit are not one step: a reload that ends between them does not stop that commit.
25. **The markers of tokens from outside issuers.** An ID-JAG names one tenant's issuer URL as its `aud`, so its key holds the tenant, as in point 22. The key of a Workload Authorization Grant is built the same way, for the time when a tenant can have `[[wag_issuers]]`; no tenant can yet. An ID token and an actor token can be valid at two tenants that trust the same issuer. With tenancy on, one leaves two markers in one transaction: one with the tenant, the issuer and the `jti` (without a `jti`, the tenant and the SHA-256 of its signing input), and one with the SHA-256 of the key that verified it and its signing input, the same at every tenant that trusts this key. So a `jti` belongs to one tenant, and the token itself is still used once in all of them together, as section 7 says. The key is part of the second because each tenant says itself where an issuer's keys are: what a tenant's own key signed is another token than what the issuer's key signed, also with the same text. Both count against the share of the tenant whose request it is. The second is kept until the token's `exp` plus 10 minutes, since another tenant's entry may allow more skew than the one that took it. So that this is enough for every entry, `[[idps]] clock_skew_seconds` is at most 600 with tenancy on: a longer one in the main config refuses the start, and one in a tenant's file refuses the tenant. An `[[actor_trust]]` entry needs no such limit: `POST /token` issues nothing for a token past its `exp`. The default tenant keeps the keys it had. A token that was used before tenancy was turned on has no second marker, and another tenant that accepts it can take it once more until it expires.

Files on disk:

23. **A tenant's files are reached from its open directory.** The path rule of section 2 judges the place a path leads to. To find it, the server opens the tenant's directory once for each load, build of its state and write, and follows a path from there one name at a time, each in the directory opened for the name before, links included. A link that leads out at any point is refused, and so is an absolute one that does not start with the tenant's directory as the server knows it. The files the server writes go into the open directory. This needs a Unix system, so tenancy is refused on others. The tenants directory itself must be the platform's alone; a start warns when its owner or mode, or those of a directory above it, say otherwise ([config reference](../reference/config.md#the-tenant-file-tenanttoml)).

26. **A tenant's file has one name, and the system must keep it so.** The server looks at the name of a file in its directory after it opened the file and again after it read it, and uses the file only when the name is still of that file and its only one. Names can change between two looks. So on Linux a start and a tenants reload with tenancy on need the kernel setting `fs.protected_hardlinks` at 1, with which an account other than root can link only a file that it owns, or may both read and write. When it is not 1 or cannot be read, the start is refused, and a reload is refused and what is in force stays. `[tenancy] allow_unprotected_hardlinks` turns that off for an operator who says that the host has it at 1 (before Linux 5.19 only root can read it), or that nobody but the platform can write in the tenants' directories; a start and each tenants reload then log which it runs on, an off setting (a warning) or an unreadable one (a note). macOS has no such setting: there the looks are best effort, and the reference says what the operator must see to. A start also warns when the owner or the mode of the tenants directory, or of a directory above it, lets another account change it.

27. **Policy work goes round the tenants** (1 Jan 2027). Section 8 shares places, connections and counts, and says nothing of the processor. Evaluating the policy, and working out the fingerprints of a call's arguments or the digest and the fingerprints of a result, take a core for as long as they last. So with tenancy on at most `[limits] max_decisions_at_once` of these run at once (unset: twice the cores, at least 4), and when all turns are taken the next goes round the tenants that wait, the default tenant among them, one each. A tenant alone may have every turn: a turn is no share that is set aside. A tenant with nothing running does not wait for the work of others, which may last long: it has its first turn at once, on top of the others, and the system shares the cores between what runs. So at most `max_decisions_at_once` and one for each busy tenant run at once. A turn covers the work on a core alone. The store is read before the turn is asked for and written after it is back, so a slow store holds none. Nor does a call wait for a turn with a transaction open: its approval is read before the wait, and taken once the policy has allowed the call. A call waits at most `[limits] decision_wait_seconds` (10) for the lock of its run and for its turn together. Then it is denied with `decision_wait_exceeded`, recorded like every denial (and with `audit_error` like every other when the audit writer has no place for its record), charged nothing, and a granted approval stays usable. The record of a result waits however long it takes, since its call has run. Dry runs, searches and lists have no bound of their own; their work leaves the line when the request goes. Whoever waits keeps a thread, so the server may start as many more as `max_in_flight` lets requests in, at most 10,000, and a tenant's results and messages are recorded at most as many at once as there are turns (at least 8, at most 64). A message of a stream waits for its place as bytes and not as a parsed value, and its stream is read no further until it is recorded; one whose client goes while it waits is dropped and not recorded. What remains: with more tenants busy at once than there is time for, each of their pieces as dear as one may be, a tenant's wait can pass its bound, and its call is denied. Not taken: a fixed share of the cores for each tenant, which leaves cores idle and is less than one core with many tenants; and a limit on the time of one evaluation, which Cedar has no way to stop ([what a call may cost](../guides/writing-policies.md#what-a-call-may-cost) bounds it before it starts). With tenancy off there is no line, and no decision changes.

### Facts used from memory, not verified

The PRs that rely on these must check them:

1. SQLite `ALTER TABLE ... ADD COLUMN ... NOT NULL DEFAULT <constant>` is allowed and does not rewrite the table.
2. Postgres 11 and later add a column with a constant default without rewriting the table.
3. Postgres row-level security does not apply to the table owner unless `FORCE ROW LEVEL SECURITY` is set, and a `SECURITY DEFINER` function runs with its owner's rights.
4. `current_setting(name, true)` returns `NULL` for a setting that is not set, rather than an error.
5. `SET LOCAL` lasts until the end of the transaction.
6. Browsers treat `http://localhost` as a secure context and accept `Secure` cookies from it.
7. Cookies are scoped by host and not by port; two ports on one host are the same site.
8. A `fetch` with a custom request header from another origin needs a CORS preflight, and without a CORS answer the request is not sent.
9. A `SameSite=Lax` cookie is sent on a top-level cross-site `GET` navigation; a `SameSite=Strict` cookie is not.
10. OpenID Connect RP-initiated logout accepts `client_id` in place of `id_token_hint`.
11. RFC 8414 and RFC 9728 put the well-known segment between the host and the path of an issuer or resource that has a path.
