/// The routers the gate wraps. A route is served on every node only on the routers its
/// [`ANY_NODE_ROUTES`] entry names: the same template on another router is leader-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listener {
    /// The main listener ([`crate::router`]), with the admin routes when they are mounted there.
    Main,
    /// The `[admin] listen` listener ([`crate::admin_router`]).
    Admin,
    /// The console listener ([`crate::admin_ui::router`]).
    Console,
    /// The identity provider's listener (the `scim` module). Every route there is leader-only.
    Scim,
}

const MAIN: &[Listener] = &[Listener::Main];
/// Where the admin routes are mounted: the main listener, or `[admin] listen`.
const ADMIN: &[Listener] = &[Listener::Main, Listener::Admin];
const CONSOLE: &[Listener] = &[Listener::Console];

/// The routes every node serves, leader or not, by router, each with the reason. Every other
/// route is leader-only ([`LEADER_ONLY_ROUTES`]); a test reads the sources and fails for a
/// route in neither list, and the server tests fail for an entry its router does not mount.
pub const ANY_NODE_ROUTES: &[(&[Listener], &str, &str)] = &[
    (MAIN, "/healthz", "liveness: the process runs"),
    (
        MAIN,
        "/readyz",
        "readiness: healthy, also on a standby, so rollouts and disruption budgets work",
    ),
    (
        MAIN,
        "/leaderz",
        "says whether this node leads; load balancers route on it",
    ),
    (
        ADMIN,
        "/admin/cluster",
        "reads only (role admin): what this node holds, its files' digests and the cluster \
         tables, so a standby shows its own drift",
    ),
    (CONSOLE, "/", "the console listener's redirect to its page"),
    (
        CONSOLE,
        "/admin/ui",
        "the console listener's redirect to its page",
    ),
    (CONSOLE, "/favicon.svg", "a static file of the console"),
    (
        CONSOLE,
        crate::admin_ui::UI_PREFIX,
        "the console's page, a static file",
    ),
    (CONSOLE, "/admin/ui/{file}", "the console's static files"),
];

/// The routes only the leader serves, each with the reason; a node that does not serve answers
/// them `503 not_leader`.
pub const LEADER_ONLY_ROUTES: &[(&str, &str)] = &[
    (
        "/admin/ui/login",
        "console sign-in: starts at the counters of the store, which only the leader reads",
    ),
    (
        "/admin/ui/callback",
        "console sign-in: writes the mark of the used sign-in and a session to the store",
    ),
    ("/admin/ui/logout", "ends a console session"),
    (
        "/admin/ui/step-up",
        "console step-up: reads the session, and starts a sign-in at the counters of the store",
    ),
    (
        "/admin/console/sessions/revoke",
        "deletes console sessions from the store, with its record",
    ),
    (
        "/admin/console/accounts",
        "reads the console accounts and their groups from the store",
    ),
    (
        "/admin/console/groups",
        "reads the groups of the console accounts from the store",
    ),
    (
        "/scim/v2/Users",
        "reads the console accounts, or creates one, with its record",
    ),
    (
        "/scim/v2/Users/{id}",
        "reads, changes or deletes a console account, with its record",
    ),
    (
        "/scim/v2/Groups",
        "reads the groups of the console accounts, or creates one, and ends sessions",
    ),
    (
        "/scim/v2/Groups/{id}",
        "reads, changes or deletes a group, and ends sessions",
    ),
    (
        "/scim/v2/ServiceProviderConfig",
        "checks the provider's token against the ones the leader has in force",
    ),
    ("/scim/v2/ResourceTypes", "as /scim/v2/ServiceProviderConfig"),
    (
        "/scim/v2/ResourceTypes/{id}",
        "as /scim/v2/ServiceProviderConfig",
    ),
    ("/scim/v2/Schemas", "as /scim/v2/ServiceProviderConfig"),
    ("/scim/v2/Schemas/{id}", "as /scim/v2/ServiceProviderConfig"),
    ("/scim/v2/Me", "as /scim/v2/ServiceProviderConfig"),
    ("/scim/v2/Bulk", "as /scim/v2/ServiceProviderConfig"),
    (
        "/token",
        "issues a token: replay markers and a lease are written",
    ),
    ("/token/renew", "extends a lease"),
    (
        "/access/v1/evaluation",
        "a decision: lease check and audit record",
    ),
    (
        "/access/v1/evaluations",
        "decisions: lease checks and audit records",
    ),
    (
        "/access/v1/search/action",
        "reads the leases and writes a search record",
    ),
    ("/mcp/{server}", "decides, records and forwards calls"),
    (
        "/ext-authz/v1/mcp/{server}",
        "decides and records for a gateway",
    ),
    (
        "/connect",
        "the user's connections at tools, read from the store, and the session, which only the leader holds",
    ),
    (
        "/connect/sign-in",
        "begins a sign-in on the connect pages, whose cookie only the leader reads",
    ),
    (
        "/connect/signed-in/{name}",
        "ends a sign-in on the connect pages and makes the session, which only the leader holds",
    ),
    (
        "/connect/to/{provider}",
        "shows what a user agrees to, and begins a flow at a tool, which only the leader holds",
    ),
    (
        "/connect/callback/{provider}",
        "ends a flow at a tool, and writes the user's connection and the records of it",
    ),
    (
        "/connect/disconnect/{provider}",
        "deletes a user's connection, and writes the record of it",
    ),
    (
        "/connect/sign-out",
        "ends a session of the connect pages",
    ),
    (
        "/connect/style.css",
        "the style sheet of the connect pages, which only the leader serves",
    ),
    (
        "/approvals/{id}",
        "reads or decides an approval, signs an approval token",
    ),
    (
        "/admin/root-token",
        "mints a root token and registers its lease",
    ),
    ("/admin/leases/revoke", "revokes leases"),
    ("/admin/leases/{lease_id}", "reads a lease"),
    ("/admin/leases/{lease_id}/revoke", "revokes a lease"),
    ("/admin/leases/{lease_id}/tree", "reads a lease tree"),
    ("/admin/budgets/refund", "refunds a charge, with its record"),
    (
        "/admin/connections/delete",
        "ends page sessions, which only the leader holds, and deletes a user's connections, with its record",
    ),
    ("/admin/audit", "reads the audit log"),
    ("/admin/audit/verify", "reads the audit log"),
    ("/admin/audit/entries/{seq}", "reads the audit log"),
    ("/admin/audit/records/{id}", "reads the audit log"),
    ("/admin/audit/checkpoints", "reads the audit log"),
    ("/admin/audit/checkpoint", "may sign a checkpoint"),
    ("/admin/audit/export", "reads the audit log"),
    ("/admin/audit/export/sinks", "reads the export cursors"),
    ("/admin/audit/prune/plan", "reads the audit log"),
    ("/admin/audit/prune", "prunes the audit log"),
    ("/admin/audit/anchors", "reads the audit log"),
    (
        "/admin/encryption/keys",
        "gives out the key rows, with its record",
    ),
    (
        "/admin/encryption/rewrap",
        "replaces wrapped keys, with its record",
    ),
    (
        "/admin/policies",
        "the policy set the leader enforces; a standby has not loaded its files into force",
    ),
    ("/admin/policies/check", "as /admin/policies"),
    ("/admin/policies/evaluate", "as /admin/policies"),
    (
        "/admin/policies/reload",
        "a reload acts on the leader, with its record",
    ),
    (
        "/admin/operators/reload",
        "a reload acts on the leader, with its record",
    ),
    (
        "/admin/agents/reload",
        "a reload acts on the leader, with its record",
    ),
    (
        "/admin/keys/reload",
        "a reload acts on the leader, with its record",
    ),
    (
        "/admin/tls/reload",
        "a reload acts on the leader, with its record",
    ),
    (
        "/admin/tenants",
        "the tenants the leader holds; a standby's may be older (mounted only with tenancy on)",
    ),
    (
        "/admin/tenants/reload",
        "a reload acts on the leader, with its record (mounted only with tenancy on)",
    ),
    (
        "/admin/tenants/{tenant}/access",
        "a grant acts on the leader, which keeps it, with its records (mounted only with \
         tenancy on)",
    ),
    (
        "/admin/tenants/{tenant}/retire",
        "a retire acts on the leader, with its records (mounted only with tenancy on)",
    ),
    (
        "/admin/guard/reload",
        "a reload acts on the leader, with its record (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit",
        "reads the platform chain (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit/verify",
        "reads the platform chain (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit/entries/{seq}",
        "reads the platform chain (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit/records/{id}",
        "reads the platform chain (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit/checkpoints",
        "reads the platform chain (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit/checkpoint",
        "may sign a checkpoint of the platform chain (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit/export",
        "reads the platform chain (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit/keys",
        "the platform chain's keys the leader holds; a standby's may be older (mounted only \
         with tenancy on)",
    ),
    (
        "/admin/platform/keys/reload",
        "a reload acts on the leader, with its record (mounted only with tenancy on)",
    ),
    ("/admin/approvals", "reads approvals"),
    ("/admin/approvals/{id}", "reads or decides an approval"),
    (
        "/.well-known/jwks.json",
        "the keys a standby loaded may be older than the leader's: a client that fetched them \
         there could trust a key the leader retired",
    ),
    (
        "/.well-known/attenuo-key-certificates.json",
        "the certificates of the keys in the JWKS, from the node that serves it",
    ),
    (
        "/.well-known/attenuo-audit-keys.json",
        "the keys that verify the audit log, as /.well-known/jwks.json: a standby's may be older",
    ),
    (
        "/.well-known/authzen-configuration",
        "metadata of the node that decides; one source with the keys",
    ),
    (
        "/.well-known/oauth-protected-resource",
        "metadata of the node that serves the resource (RFC 9728)",
    ),
    (
        "/.well-known/oauth-protected-resource/mcp/{server}",
        "metadata of the node that serves the resource (RFC 9728)",
    ),
    (
        "/.well-known/oauth-authorization-server",
        "metadata of the node that issues tokens (RFC 8414)",
    ),
    // The routes of the tenants other than the default (plan PR 8, mounted only with tenancy
    // on): each as the default tenant's route it serves, for the same reason.
    ("/t/{tenant}/token", "as /token"),
    ("/t/{tenant}/token/renew", "as /token/renew"),
    (
        "/t/{tenant}/access/v1/evaluation",
        "as /access/v1/evaluation",
    ),
    (
        "/t/{tenant}/access/v1/evaluations",
        "as /access/v1/evaluations",
    ),
    (
        "/t/{tenant}/access/v1/search/action",
        "as /access/v1/search/action",
    ),
    (
        "/t/{tenant}/connect",
        "as /connect",
    ),
    (
        "/t/{tenant}/connect/sign-in",
        "as /connect/sign-in",
    ),
    (
        "/t/{tenant}/connect/signed-in/{name}",
        "as /connect/signed-in/{name}",
    ),
    (
        "/t/{tenant}/connect/to/{provider}",
        "as /connect/to/{provider}",
    ),
    (
        "/t/{tenant}/connect/callback/{provider}",
        "as /connect/callback/{provider}",
    ),
    (
        "/t/{tenant}/connect/disconnect/{provider}",
        "as /connect/disconnect/{provider}",
    ),
    (
        "/t/{tenant}/connect/sign-out",
        "as /connect/sign-out",
    ),
    (
        "/t/{tenant}/connect/style.css",
        "as /connect/style.css",
    ),
    ("/t/{tenant}/approvals/{id}", "as /approvals/{id}"),
    ("/t/{tenant}/mcp/{server}", "as /mcp/{server}"),
    (
        "/t/{tenant}/ext-authz/v1/mcp/{server}",
        "as /ext-authz/v1/mcp/{server}",
    ),
    (
        "/t/{tenant}/.well-known/jwks.json",
        "as /.well-known/jwks.json",
    ),
    (
        "/t/{tenant}/.well-known/attenuo-key-certificates.json",
        "as /.well-known/attenuo-key-certificates.json",
    ),
    (
        "/t/{tenant}/.well-known/attenuo-audit-keys.json",
        "as /.well-known/attenuo-audit-keys.json",
    ),
    (
        "/.well-known/authzen-configuration/t/{tenant}",
        "as /.well-known/authzen-configuration",
    ),
    (
        "/.well-known/oauth-protected-resource/t/{tenant}",
        "as /.well-known/oauth-protected-resource",
    ),
    (
        "/.well-known/oauth-protected-resource/t/{tenant}/mcp/{server}",
        "as /.well-known/oauth-protected-resource/mcp/{server}",
    ),
    (
        "/.well-known/oauth-authorization-server/t/{tenant}",
        "as /.well-known/oauth-authorization-server",
    ),
    (
        "/t/{tenant}",
        "answers 404 only, but resolves the tenant (its state is built on the leader)",
    ),
    (
        "/t/{tenant}/{*rest}",
        "answers 404 only, but resolves the tenant (its state is built on the leader)",
    ),
    (
        "/admin/whoami",
        "names the caller from the operators the node loaded: a standby's may still list an \
         operator the leader removed",
    ),
    // The admin routes of the tenants other than the default (plan PR 10, mounted only with
    // tenancy on): each as the default tenant's admin route it serves.
    (
        "/t/{tenant}/admin/whoami",
        "as /admin/whoami, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/readyz",
        "a tenant's readiness: reads the tenant's audit head and the state of its notifiers and \
         export sinks, which run on the leader (and a platform admin's access lives on the leader)",
    ),
    (
        "/admin/readyz",
        "mounted only in the tenants' handler router, reached through /t/{tenant}/admin/readyz \
         (above)",
    ),
    (
        "/t/{tenant}/admin/leases/revoke",
        "as /admin/leases/revoke, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/leases/{lease_id}",
        "as /admin/leases/{lease_id}, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/leases/{lease_id}/revoke",
        "as /admin/leases/{lease_id}/revoke, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/leases/{lease_id}/tree",
        "as /admin/leases/{lease_id}/tree, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/budgets/refund",
        "as /admin/budgets/refund, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/connections/delete",
        "as /admin/connections/delete, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit",
        "as /admin/audit, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit/verify",
        "as /admin/audit/verify, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit/entries/{seq}",
        "as /admin/audit/entries/{seq}, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit/records/{id}",
        "as /admin/audit/records/{id}, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit/checkpoints",
        "as /admin/audit/checkpoints, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit/checkpoint",
        "as /admin/audit/checkpoint, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit/export",
        "as /admin/audit/export, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit/export/sinks",
        "as /admin/audit/export/sinks, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/encryption/keys",
        "as /admin/encryption/keys, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/policies",
        "as /admin/policies, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/policies/evaluate",
        "as /admin/policies/evaluate, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/policies/reload",
        "as /admin/policies/reload, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/keys/reload",
        "as /admin/keys/reload, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/approvals",
        "as /admin/approvals, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/approvals/{id}",
        "as /admin/approvals/{id}, for the tenant (and a platform admin's access lives on the leader)",
    ),
];

/// Whether `route` (a matched route template, `None` for a path no route matched) is served
/// on every node by the router `on`.
pub fn any_node(on: Listener, route: Option<&str>) -> bool {
    route.is_some_and(|r| {
        ANY_NODE_ROUTES
            .iter()
            .any(|(at, p, _)| *p == r && at.contains(&on))
    })
}
