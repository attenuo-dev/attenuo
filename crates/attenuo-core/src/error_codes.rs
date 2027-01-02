//! The stable error codes the server and its proxy answer with, in one table.
//!
//! Every error body the server sends names one of these codes:
//!
//! - **REST** (every route but `/mcp/{server}`, the AuthZEN routes included):
//!   `{"error": <OAuth-style error>, "code": <code>, "detail": <text>}`, plus
//!   `error_description` where one is set. `code` is the refusal's specific reason: a reason
//!   the route names (sent with no `error_description`), else `error_description` when the
//!   answer has one, else `error` when no more specific reason exists.
//! - **JSON-RPC** (the MCP proxy): `{"error": {"code": <number>, "message": <text>,
//!   "data": {"code": <code>, ...}}}`. Where `data.reason` is present it equals `data.code`.
//! - **AuthZEN batch entry**: `{"decision": false, "context": {"error": {"status", "code",
//!   "message"}}}`.
//!
//! A code is never reworded: a client may match on it. The texts (`detail`, `message`) are for
//! people and may change in any release. A code that is also a decision `reason` (a deny of
//! the decision pipeline, recorded in the audit log and returned as AuthZEN `context.reason`)
//! is marked [`ErrorCode::reason`]; for those the code and the reason are the same string.
//!
//! The server and the proxy check each answer against this table in debug builds, and the
//! server's tests check that every code a source file names is listed here, that no code is
//! listed twice, and that the list in `docs/reference/http-api.md` matches it.

/// One REST form of a code: the HTTP status and the `error` member sent with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rest {
    /// HTTP status.
    pub status: u16,
    /// The `error` member (an OAuth 2.0 error code where one fits).
    pub error: &'static str,
}

/// One JSON-RPC form of a code: the error number and the HTTP status of the answer that
/// carries it (200 for an error inside a JSON-RPC response or an SSE event).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonRpc {
    /// JSON-RPC `error.code`.
    pub number: i64,
    /// HTTP status of the answer.
    pub status: u16,
}

/// One stable error code and every form it is sent in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorCode {
    /// The code: snake_case ASCII, never reworded.
    pub code: &'static str,
    /// The REST answers that carry it (also the AuthZEN routes' error answers).
    pub rest: &'static [Rest],
    /// The proxy's JSON-RPC errors that carry it as `data.code`.
    pub jsonrpc: &'static [JsonRpc],
    /// Also a deny `reason` of the decision pipeline (audit `reason`, AuthZEN
    /// `context.reason` of a `decision: false`, JSON-RPC `data.reason`).
    pub reason: bool,
    /// What it means, in a sentence, for the reference docs.
    pub meaning: &'static str,
}

use crate::jsonrpc::{
    CODE_APPROVAL_REQUIRED as APPROVAL, CODE_DENIED as DENIED,
    CODE_INVALID_PARAMS as INVALID_PARAMS, CODE_INVALID_REQUEST as INVALID_REQUEST,
    CODE_PARSE_ERROR as PARSE, CODE_TOO_MANY as TOO_MANY, CODE_UNAUTHORIZED as UNAUTHORIZED,
    CODE_UNAVAILABLE as UNAVAILABLE, CODE_UNKNOWN_SERVER as UNKNOWN_SERVER,
    CODE_UPSTREAM as UPSTREAM, CODE_URL_ELICITATION_REQUIRED as OPEN_URL,
};

const fn r(status: u16, error: &'static str) -> Rest {
    Rest { status, error }
}

const fn j(number: i64, status: u16) -> JsonRpc {
    JsonRpc { number, status }
}

const fn e(
    code: &'static str,
    rest: &'static [Rest],
    jsonrpc: &'static [JsonRpc],
    meaning: &'static str,
) -> ErrorCode {
    ErrorCode {
        code,
        rest,
        jsonrpc,
        reason: false,
        meaning,
    }
}

/// A code that is also a deny `reason` of the decision pipeline.
const fn d(
    code: &'static str,
    rest: &'static [Rest],
    jsonrpc: &'static [JsonRpc],
    meaning: &'static str,
) -> ErrorCode {
    ErrorCode {
        code,
        rest,
        jsonrpc,
        reason: true,
        meaning,
    }
}

const BAD_REQUEST: &[Rest] = &[r(400, "invalid_request")];
const BAD_GRANT: &[Rest] = &[r(400, "invalid_grant")];
const BAD_CLIENT: &[Rest] = &[r(401, "invalid_client")];
const BEARER: &[Rest] = &[r(401, "unauthorized")];
/// A refused hop-0 credential at `POST /token`, or a refused ID token at the approval routes.
const CREDENTIAL: &[Rest] = &[r(400, "invalid_grant"), r(401, "invalid_token")];
const UNAVAILABLE_503: &[Rest] = &[r(503, "temporarily_unavailable")];
/// A `resource` (RFC 8707 §2) refused at `POST /token`.
const TARGET: &[Rest] = &[r(400, "invalid_target")];
const DENY: &[JsonRpc] = &[j(DENIED, 200)];
/// A lease that is no longer live: the proxy's 401, the end event of a cut stream, or a call
/// denied by the pipeline.
const LEASE: &[JsonRpc] = &[j(UNAUTHORIZED, 401), j(UNAUTHORIZED, 200), j(DENIED, 200)];
const NONE: &[Rest] = &[];
const NO_RPC: &[JsonRpc] = &[];

/// Every stable error code, sorted by code.
#[rustfmt::skip]
pub const ERROR_CODES: &[ErrorCode] = &[
    e("actor_control_character", BAD_REQUEST, NO_RPC, "The exchange's `actor` holds a control character (U+0000 to U+001F, U+007F to U+009F)."),
    e("actor_mismatch", BAD_REQUEST, NO_RPC, "The authenticated agent, actor token or Workload Authorization Grant (`subject_prefix` + `sub`) is not the request's `actor`."),
    e("actor_not_permitted", BAD_REQUEST, NO_RPC, "The actor is not in the parent token's `may_act`."),
    e("actor_token_audience_mismatch", BAD_REQUEST, NO_RPC, "The actor token's audience is not this server."),
    e("actor_token_bad_signature", BAD_REQUEST, NO_RPC, "The actor token's signature does not verify."),
    e("actor_token_expired", BAD_REQUEST, NO_RPC, "The actor token has expired, or expires now."),
    e("actor_token_invalid_spiffe_id", BAD_REQUEST, NO_RPC, "The actor token's subject is not a valid SPIFFE id."),
    e("actor_token_malformed", BAD_REQUEST, NO_RPC, "The actor token is not a well-formed JWT, or its header has `crit` (this server understands no JWS extension)."),
    e("actor_token_missing_claim", BAD_REQUEST, NO_RPC, "The actor token lacks a required claim, or its `exp`, `nbf` or `iat` is not a number."),
    e("actor_token_missing_kid", BAD_REQUEST, NO_RPC, "The actor token names no `kid`."),
    e("actor_token_not_accepted", BAD_REQUEST, NO_RPC, "`[token] actor_auth` does not accept actor tokens, or a Workload Authorization Grant came with one."),
    e("actor_token_not_yet_valid", BAD_REQUEST, NO_RPC, "The actor token is not valid yet."),
    e("actor_token_required", BAD_CLIENT, NO_RPC, "`[token] actor_auth` requires an actor token."),
    e("actor_token_typ_mismatch", BAD_REQUEST, NO_RPC, "The actor token's `typ` header is not a string, names another kind of token, or is neither `JWT`, `JOSE` nor one of its `[[actor_trust]]` entry's `token_types`."),
    e("actor_token_type_unsupported", BAD_REQUEST, NO_RPC, "`actor_token_type` is not `urn:ietf:params:oauth:token-type:jwt`."),
    e("actor_token_unknown_kid", BAD_REQUEST, NO_RPC, "The actor token's `kid` is not in its issuer's keys."),
    e("actor_token_unmapped_subject", BAD_REQUEST, NO_RPC, "The actor token's subject maps to no agent, or to an agent id under the `subject_prefix` of a `[[wag_issuers]]` entry, which only that entry's Workload Authorization Grants may name."),
    e("actor_token_unsupported_alg", BAD_REQUEST, NO_RPC, "The actor token's algorithm is not accepted."),
    e("actor_token_untrusted_issuer", BAD_REQUEST, NO_RPC, "The actor token's issuer is not an `[[actor_trust]]` entry."),
    e("admin_action_not_audited", &[r(500, "server_error"), r(503, "temporarily_unavailable")], NO_RPC, "A policy reload, a TLS certificate reload, an operators or agents reload that adds or widens anything (one that only takes away is applied, see [Operators reload](#operators-reload)), a budget refund on the experimental Postgres store ([Budget refund](#budget-refund)), a keys reload that drops an audit key on the leader of a cluster on that store ([leader fencing](#leader-fencing)), a tenants reload ([Tenants](#tenants)), a tenant name's retire ([Tenant names](#tenant-names)), or a console sign-in or step-up ([Step-up](#step-up): the new session is deleted before its cookie is sent, a raised session is put back as it was, or ends when it cannot be), passed its checks but its audit record could not be written, so the change was not applied: what was in force stays in force. Also a [key bundle](#the-key-bundle) that was asked for: it is not given. A tenant name's retire is the one exception: when the store cannot tell whether it was made, the message says that the name may be retired, and the server drops the tenant until a tenants reload has read the name again. 503 when the audit log is at its bound of unsigned entries and the external signer cannot sign, when the log is sealed and the tenant's encryption keys cannot be used (out of reach, or withdrawn; no released server seals its log), or when a retire could not read the tenant's import from another store (retry later); 500 when the log itself fails. The cause is in the server log."),
    e("admin_auth_rate_limited", &[r(429, "rate_limited")], NO_RPC, "Too many failed admin sign-ins from this address within the minute (`[limits] admin_failed_auth_per_minute`): every admin request from it is refused until the minute ends; retry after `Retry-After`."),
    e("admin_credential_expired", BEARER, NO_RPC, "The admin bearer is an `[[admin.operators]]` credential whose `expires_at` has passed."),
    e("admin_disabled", &[r(403, "admin_disabled")], NO_RPC, "The admin API is turned off."),
    e("admin_role_insufficient", &[r(403, "admin_role_insufficient")], NO_RPC, "The admin credential's role is below the one the route needs; the message names the role needed. Also `POST /admin/tenants/{tenant}/access` (with tenancy on) when an operators reload lowered the credential's role below `admin` between the access's check and its grant (a `deny` follows its records in both chains)."),
    e("agent_control_character", BAD_REQUEST, NO_RPC, "The `agent` of `POST /admin/root-token` holds a control character (U+0000 to U+001F, U+007F to U+009F)."),
    e("agent_token_refused", &[r(403, "agent_token_refused")], NO_RPC, "A delegation token cannot decide an approval."),
    e("agents_invalid", &[r(422, "agents_invalid")], NO_RPC, "The reloaded config file does not parse, its `[[agents]]` or `[[peps]]` break a startup rule, or the files they name are not read within 20 s; the agents and peps in force are unchanged."),
    e("agents_reload_empties", &[r(422, "agents_reload_empties")], NO_RPC, "The reloaded config file has no `[[agents]]` (or no `[[peps]]`) while some are in force, as an empty or cut-off file has; refused unless `allow_empty` is sent. The agents and peps in force are unchanged."),
    e("already_refunded", &[r(409, "already_refunded")], NO_RPC, "The budget charge was already refunded."),
    d("approval_declined", NONE, DENY, "The policy gates this call, and the same hop, proving the same DPoP key or TLS client certificate (or none), asked for it in an approval that was declined less than `[approvals] decline_blocks_retry_seconds` ago; no new approval is opened until `blocked_until`. Also the `reason` of an `approval_grant` record that declined an approval."),
    e("approval_expired", &[r(409, "approval_expired")], NO_RPC, "The approval, or the lease it is bound to, has expired."),
    d("approval_holder_required", NONE, DENY, "The policy gates this call, and the request proved no DPoP key or TLS client certificate (a PEP's unsigned AuthZEN chain) while the hop's token is bound to one, or its lease was issued before the server recorded token bindings (ADR-0033); no approval is opened. The hop asks with its own token."),
    d("approval_invalid", NONE, DENY, "A presented approval token does not verify, is for another call, or names an approval that is no longer granted; or the call's granted approval was asked for with a DPoP key or TLS client certificate this request does not prove."),
    e("approval_not_pending", &[r(409, "approval_not_pending")], NO_RPC, "The approval is already decided."),
    d("approval_required", NONE, &[j(APPROVAL, 200)], "The policy asks a person to approve this exact call first."),
    e("approval_token_not_accepted", BAD_REQUEST, NO_RPC, "An AuthZEN action search carries `context.approval_token`; an approval token is spent only by the one decision it names."),
    e("approval_unrecorded", &[r(409, "approval_unrecorded")], NO_RPC, "The approval cannot be decided: a change to it (its request, or an earlier grant) is not recorded in the audit log, so the server holds it in memory and no call can use it. The record could not be written and the change could not be undone, or the change was undone or abandoned before its record; the agent asks again once it expires. See `undo_failed_total`."),
    d("argument_case_mismatch", NONE, DENY, "A top-level call argument name differs only in case from a name the decision reads for the tool (its catalog entry, a constraint or run limit of a capability that covers it, a loaded policy), which an upstream that ignores case would read as that name."),
    d("argument_control_character", NONE, DENY, "A string or a member name anywhere in the call's arguments holds a control character other than tab, line feed or carriage return (U+0000 to U+001F, U+007F, U+0080 to U+009F), outside an input the catalog's `allow_control_characters` names."),
    d("argument_name_too_long", NONE, DENY, "An argument name of the call, or a member name anywhere in its arguments, has more than 1,024 bytes of UTF-8. No other rule about the arguments is checked."),
    e("attribute_fixed_by_grant", &[r(403, "attribute_fixed_by_grant")], NO_RPC, "The root grant fixes this attribute; the request may not set it."),
    d("attribute_type_mismatch", NONE, DENY, "An originating-user attribute does not have its declared type."),
    e("audience_mismatch", CREDENTIAL, NO_RPC, "The credential's audience is not this server."),
    d("audit_error", NONE, DENY, "The decision could not be written to the audit log, or the server cannot say whether it was (fail closed). In the second case the decision keeps its run-limit charge and its approval; see `audit_outcome_unknown`."),
    e("audit_outcome_unknown", &[r(500, "server_error")], NO_RPC, "The commit of the audit record failed in a way that left its outcome open (an I/O error at the commit, say), and the server could not show the record is absent: it may be in the log. What the request did is not applied, and nothing it charged is given back. A decision in this state is denied with `audit_error` instead, and keeps its run-limit charge and its approval. See [Commits with an unknown outcome](../design/server.md#commits-with-an-unknown-outcome)."),
    e("audit_pruned", &[r(410, "audit_pruned")], NO_RPC, "The audit entries asked for were pruned (`[audit.retention]`); the body names the boundary."),
    e("audit_rollback_detected", UNAVAILABLE_503, &[j(UNAVAILABLE, 503)], "This node found that the database lost audit entries it had seen or shipped (experimental Postgres store): the audit head moved back, or the database is behind the newest checkpoint the sink acknowledged or an export cursor. A failover to a standby that was behind, or a restore, does this. The node never leads again until it restarts, and every route but the probes, `/leaderz` and the public metadata answers so. Do not just restart: follow [the recovery steps](../guides/postgres-durability.md#when-a-rollback-is-detected)."),
    e("audit_signer_latched", &[r(500, "server_error")], NO_RPC, "An audit row that this server wrote was changed on disk before a checkpoint covered it, so the audit checkpoint signer latched: until the server restarts no checkpoint (`GET /admin/audit/checkpoint`) or prune (`POST /admin/audit/prune`) is made, and the log takes records only up to its bound of unsigned entries (with `checkpoint_every = 0` there is no bound, so appends go on). A restart trusts the file as it is: compare and restore the audit database first. See [When the checkpoint signer finds a bad audit row](../guides/deploying.md#when-the-checkpoint-signer-finds-a-bad-audit-row)."),
    e("audit_single_writer_latched", &[r(500, "server_error")], NO_RPC, "Another process wrote to this server's audit log (a second server on the same database file, or a tool), so the server latched: it writes no audit record, also after a restart, until the operator acknowledges the latch offline with `attenuo audit single-writer`, and every request that needs one is refused (a decision is denied with `audit_error`). The other process's records are left as they are. `/readyz` answers 503 with `checks.audit_single_writer` `\"latched\"`. See [When another process writes to the audit log](../guides/deploying.md#when-another-process-writes-to-the-audit-log)."),
    e("authzen_name_mismatch", BAD_REQUEST, NO_RPC, "An AuthZEN evaluation names the MCP server or the tool in more than one member and the names differ, or one of those members is not a string: `action.properties.server` and `resource.properties.server` must be equal, `resource.properties.tool` must be `action.name`, and `resource.id` must be `<server>/<tool>` or `<server>`. An action search's `resource.properties.server` and `resource.id` must name the same server the same way. A member that is absent or `null` names nothing."),
    e("bad_signature", CREDENTIAL, NO_RPC, "The credential's signature does not verify."),
    e("batch_too_large", &[r(400, "batch_too_large")], &[j(INVALID_REQUEST, 400)], "An AuthZEN batch has more entries than `[authzen] max_batch`, or a JSON-RPC batch a client sent to `/mcp/{server}` holds more than 256 messages (`attenuo_proxy::MAX_BATCH_MESSAGES`): refused whole, with a null id, before any of it is screened, decided or forwarded."),
    d("budget_error", NONE, DENY, "The run-limit counters could not be read or written (fail closed)."),
    d("budget_exhausted", NONE, DENY, "The call would exceed a run limit of the token."),
    d("capability_denied", NONE, &[j(DENIED, 200), j(DENIED, 403)], "The token's capabilities do not permit the call; with HTTP 403, they name no capability for an upstream that has `[upstreams.credential]`, so nothing is sent there."),
    e("chain_mismatch", &[r(400, "chain_mismatch")], NO_RPC, "The chain in the body is not the bearer token's chain."),
    d("chain_not_issued", &[r(400, "invalid_grant"), r(403, "chain_not_issued")], LEASE, "The chain is not the one this server issued for its leases. For a token (at `POST /token` and `POST /token/renew`, 400 `invalid_grant`): its signature verifies and its leases are live, but the lease store holds another chain for one of them, or none. For a PEP's unsigned body chain (403): one of its hops is not what this server issued."),
    e("chain_too_deep", &[r(400, "invalid_scope")], NO_RPC, "An exchange's chain would be deeper than `[issuer] max_depth`."),
    e("chain_too_long", NONE, &[j(INVALID_REQUEST, 400)], "A tool call, or any other request that needs a decision, sent with a session id whose token's delegation chain names more than 4,096 bytes as JSON (the run, the user, and the agent and lease of each hop, with the chain's digest): the proxy keeps those names while it awaits the call's answer, and holds each to that bound. Refused before it is decided, with a null id and no `Retry-After`; a batch gets it as an entry for each call refused so. It is refused so whenever that token sends a call in a session: other requests, and a call sent without a session id, pass."),
    e("charge_pruned", &[r(410, "charge_pruned")], NO_RPC, "The budget charge of the decision was pruned."),
    e("check_unavailable", &[r(409, "check_unavailable")], NO_RPC, "The policy check cannot run in this configuration."),
    e("client_assertion_audience_mismatch", BAD_CLIENT, NO_RPC, "The client assertion's `aud` is not exactly this server's issuer identifier (`[issuer] issuer`)."),
    e("client_assertion_expired", BAD_CLIENT, NO_RPC, "The client assertion has expired."),
    e("client_assertion_lifetime_too_long", BAD_CLIENT, NO_RPC, "The client assertion's `exp` is further ahead than `[token] client_assertion_max_lifetime_seconds`."),
    e("client_assertion_malformed", BAD_CLIENT, NO_RPC, "The client assertion is not a well-formed JWT, its header has `crit` (this server understands no JWS extension), or its `typ` names another kind of token."),
    e("client_assertion_missing_claim", BAD_CLIENT, NO_RPC, "The client assertion lacks `exp` or `jti`, or its `exp`, `nbf` or `iat` is not a number."),
    e("client_assertion_not_yet_valid", BAD_CLIENT, NO_RPC, "The client assertion's `nbf` or `iat` is in the future."),
    e("client_assertion_replayed", BAD_CLIENT, NO_RPC, "The client assertion (its `jti`) was already used."),
    e("client_assertion_subject_mismatch", BAD_CLIENT, NO_RPC, "The client assertion's `iss` and `sub` are not both the client id, or differ from the request's client id."),
    e("client_assertion_type_unsupported", BAD_REQUEST, NO_RPC, "`client_assertion_type` is not `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`."),
    e("client_assertion_unsupported_alg", BAD_CLIENT, NO_RPC, "The client assertion's `alg` is not one the server accepts (RS256, ES256, EdDSA)."),
    e("client_auth_missing", BAD_CLIENT, NO_RPC, "No client credentials were sent."),
    e("client_auth_not_accepted", BAD_REQUEST, NO_RPC, "`[token] actor_auth` does not accept client credentials, or a Workload Authorization Grant came with them to a `[[wag_issuers]]` entry with `client_auth = \"none\"`."),
    e("client_authentication_failed", BAD_CLIENT, NO_RPC, "The client id or secret is wrong, the client has no credential of the kind sent, or a client assertion is not signed by one of the client's keys (unknown client, unknown `kid`, a key of another algorithm, a bad signature: one answer)."),
    e("client_cert_header_malformed", BAD_REQUEST, NO_RPC, "On the `[server.forwarded_client_cert]` listener, `Client-Cert` or `Client-Cert-Chain` is not a well-formed RFC 9440 header: not one byte sequence, parameters, a repeated line, bad base64, too large, too many intermediates, a chain without a leaf, or not a certificate."),
    e("client_cert_header_not_accepted", BAD_REQUEST, NO_RPC, "A `Client-Cert` or `Client-Cert-Chain` header was sent to a listener other than the `[server.forwarded_client_cert]` listener, while that section is set."),
    e("client_certificate_mismatch", &[r(401, "invalid_token")], &[j(UNAUTHORIZED, 401)], "The token is bound to a TLS client certificate (`cnf.x5t#S256`) and the request shows another certificate."),
    e("client_certificate_required", &[r(401, "invalid_token")], &[j(UNAUTHORIZED, 401)], "The token is bound to a TLS client certificate (`cnf.x5t#S256`) and the request shows none: a plain-HTTP listener, a TLS connection without a client certificate, or the gateway route."),
    e("client_certificate_revocation_unknown", &[r(401, "invalid_client"), r(401, "invalid_token")], &[j(UNAUTHORIZED, 401)], "A CA-issued TLS client certificate (`tls_client_auth`) whose entry has `tls_client_crl_paths` cannot be shown not revoked: the CRL of a CA in its path is stale under `tls_client_crl_stale = \"refuse\"`, or missing under `tls_client_crl_missing = \"refuse\"`, or the CA was ignored at load (a CRL of the entry revokes it, or its certificate has expired) whatever the rules say. For a token bound to such a certificate, also any other failure of the entry's check (an expired certificate, a path that no longer builds)."),
    e("client_certificate_revoked", &[r(401, "invalid_client"), r(401, "invalid_token")], &[j(UNAUTHORIZED, 401)], "A CA-issued TLS client certificate (`tls_client_auth`), or a CA certificate in its path, is listed by the CRL of its issuer in the entry's `tls_client_crl_paths`: at client authentication, and for a token bound to that certificate."),
    e("client_crl_older", &[r(422, "client_crl_older")], NO_RPC, "An agents reload would put a CRL of a CA in force that is older than the one in force (an earlier `thisUpdate`, or a smaller or missing `cRLNumber`); the agents and peps in force are unchanged."),
    e("client_id_mismatch", CREDENTIAL, NO_RPC, "The credential was issued to another client."),
    e("cluster_in_force_unrecorded", &[r(503, "temporarily_unavailable")], NO_RPC, "A reload on the leader of a cluster (experimental Postgres store) passed its checks but the record of the digests in force (`cluster_in_force`), which is written in one transaction with the reload's audit record, could not be written, so the reload was not applied: what was in force stays in force. Retry; the cause is in the server log. With tenancy on, the message says when the record would have more entries for tenants than the store takes (65,536). A disabled or removed tenant takes room until its name is retired."),
    e("config_file_mismatch", &[r(422, "config_file_mismatch")], NO_RPC, "The reloaded config file's `[issuer]` (its key files aside) or `[audit]` differs from the running config, so it may be another server's file; refused unless `allow_mismatch` is sent. The agents and peps, or the keys, in force are unchanged."),
    e("config_unreadable", &[r(500, "server_error")], NO_RPC, "The config file the server was started with cannot be read, or is not read within 10 s, so the operators, the agents and peps, or the keys were not reloaded; the cause is in the server log only."),
    e("console_account_inactive", &[r(403, "console_account_inactive")], NO_RPC, "The identity provider switched this account off for the console, so a sign-in made no session, or a step-up ended the session. Only the identity provider can switch it on again: there is no admin route for it. Needs `[admin_ui.scim]`."),
    e("console_account_unknown", &[r(403, "console_account_unknown")], NO_RPC, "The identity provider never sent this account to the console and `[admin_ui.scim] unknown_accounts` is `\"refuse\"`, so a sign-in made no session, or a step-up ended the session. The account must be assigned to the console's app at the identity provider: there is no admin route for it. Needs `[admin_ui.scim]`."),
    e("console_csrf_mismatch", &[r(403, "console_csrf_mismatch")], NO_RPC, "A console request authenticated by the session cookie has no `X-Attenuo-CSRF` header, or not the session's CSRF token (`GET /admin/whoami` answers it). Nothing was done."),
    e("console_idp_unavailable", &[r(503, "console_idp_unavailable")], NO_RPC, "Console sign-in cannot reach the identity provider (discovery, token endpoint or keys), or refuses its discovery document; the cause is in the server log only."),
    e("console_login_code_refused", &[r(400, "console_login_code_refused")], NO_RPC, "The identity provider's token endpoint refused the authorization code (used, expired or not for this client), or its answer was not a 200 with an ID token (a redirect is `console_idp_unavailable`)."),
    e("console_login_id_token_invalid", &[r(400, "console_login_id_token_invalid")], NO_RPC, "The ID token of a console sign-in failed a check; `detail` is the fixed sub-code (`bad_signature`, `credential_audience_mismatch`, `expired`, `nonce_mismatch`, ...)."),
    e("console_login_idp_error", &[r(400, "console_login_idp_error")], NO_RPC, "The identity provider answered the console sign-in with an error, or with an `iss` that is not the configured issuer. What it sent is not shown."),
    e("console_login_no_role", &[r(403, "console_login_no_role")], NO_RPC, "The account signed in at the identity provider, but no `[[admin_ui.oidc.roles]]` mapping gives it a role; no session was made."),
    e("console_login_state_invalid", &[r(400, "console_login_state_invalid")], NO_RPC, "The console sign-in callback has no `state`, or no login cookie of the browser that started the sign-in, or the sign-in is older than 10 minutes, was used, was cancelled by a revocation, or is being completed by another request at this moment."),
    e("console_origin_mismatch", &[r(403, "console_origin_mismatch")], NO_RPC, "A console request authenticated by the session cookie that is not a `GET` has no `Origin` header, or not the console's origin. Nothing was done."),
    e("console_session_invalid", &[r(401, "console_session_invalid")], NO_RPC, "The console session cookie names no live session: not made by a server with this issuer key and these settings, unknown, logged out, past its idle timeout or absolute lifetime, made with another `issuer` or `client_id` than the configured one, or with claims that map to no role any more."),
    e("console_sessions_full", &[r(503, "console_sessions_full")], NO_RPC, "The console has as many live sessions as it keeps; the sign-in made none. With tenancy on, also a sign-in whose roles all come from tenants' `[[console_roles]]` when such sessions hold seven eighths of the table, which keeps the rest for the platform's own roles (`detail` says so)."),
    e("console_sign_in_again", &[r(401, "console_sign_in_again")], NO_RPC, "Accounts or groups changed at the identity provider after this console sign-in began, and the change may concern this account, so it made no session; sign in again. Needs `[admin_ui.scim]`."),
    e("console_sign_ins_full", &[r(503, "console_sign_ins_full")], NO_RPC, "No place to ask the identity provider from came free in time for a console sign-in that is back from it: too many are being completed, or the provider asked for a pause (it answered 429 or 5xx), or it refused three codes of this account while the sign-in waited. The answer has `Retry-After`. The sign-in is still good, so loading the page again after that time goes on with it."),
    e("console_step_up_acr_mismatch", &[r(403, "console_step_up_acr_mismatch")], NO_RPC, "The identity provider answered a console step-up with an `acr` other than `[admin_ui.oidc] step_up_acr`; the session was left as it was."),
    e("console_step_up_auth_time_missing", &[r(400, "console_step_up_auth_time_missing")], NO_RPC, "The ID token of a console step-up has no `auth_time`, or one that is not a number, so the console cannot tell how recent the sign-in is. With such a provider the step-up actions are not available to console sessions; use the CLI with an admin token."),
    e("console_step_up_no_role", &[r(403, "console_step_up_no_role")], NO_RPC, "The ID token of a console step-up maps to no role under the role mappings in force (the account was removed from its group at the identity provider since it signed in); the session was ended."),
    e("console_step_up_not_fresh", &[r(400, "console_step_up_not_fresh")], NO_RPC, "The ID token of a console step-up has an `auth_time` from before the step-up started (the provider did not sign the user in again), or more than 60 seconds ahead of the server's clock; the session was left as it was."),
    e("console_step_up_subject_mismatch", &[r(403, "console_step_up_subject_mismatch")], NO_RPC, "The identity provider signed in another account than that of the console session the step-up was for: another issuer or `sub`, or, with `[admin_ui.scim]`, another value of `join_claim`. The session was left as it was."),
    e("console_token_login_disabled", &[r(403, "console_token_login_disabled")], NO_RPC, "A bearer was sent to the console listener while `[admin_ui.oidc] allow_token_login = false`; sign in, or use the admin API."),
    e("credential_audience_mismatch", CREDENTIAL, NO_RPC, "The ID token was not issued to the presenting agent: its `aud` or `azp` names another client."),
    e("credential_cert_mismatch", BAD_GRANT, NO_RPC, "The ID-JAG is bound to a TLS client certificate (`cnf.x5t#S256`) and the agent authenticated with another certificate."),
    e("credential_cert_required", BAD_GRANT, NO_RPC, "The ID-JAG is bound to a TLS client certificate (`cnf.x5t#S256`) and the agent did not authenticate with a verified client certificate on this request, or `[token] tls_client_certificate_bound_access_tokens` is off."),
    e("credential_cnf_unsupported", BAD_GRANT, NO_RPC, "The ID-JAG's `cnf` is not one this server checks: both `jkt` and `x5t#S256`, another member, or an `x5t#S256` that is not a base64url SHA-256."),
    e("credential_expired", BAD_GRANT, NO_RPC, "The hop-0 credential expires before the token could be issued."),
    e("credential_pop_mismatch", BAD_GRANT, NO_RPC, "The DPoP proof is by another key than the one the ID-JAG is bound to (`cnf.jkt`)."),
    e("credential_pop_required", BAD_GRANT, NO_RPC, "The ID-JAG is bound to a DPoP key (`cnf.jkt`) and the request has no DPoP proof that this server checks, or its `cnf` is not an object, is empty, or has a `jkt` that is not a non-empty string."),
    e("credential_type_not_accepted", BAD_GRANT, NO_RPC, "The credential's issuer is an `[[idps]]` entry whose `credentials` does not list this kind (an ID token or an ID-JAG)."),
    d("decision_wait_exceeded", NONE, DENY, "With `[tenancy]` on: the call waited `[limits] decision_wait_seconds` for its turn while other work of its tenant ran, or for calls of its run (or of a run that shares its lock) before it, and was not decided. Nothing was charged. It can be sent again. Also recorded for a call whose request went away while it waited."),
    e("delegated_keys_not_withdrawn", &[r(503, "temporarily_unavailable")], NO_RPC, "A keys reload with `withdraw_delegated_keys`: the store did not take the withdrawal of the delegated token keys, so it is not done for the other nodes nor after a restart. The server that answers trusts none of these keys from now on, signs no token, and tries again by itself. Send the request again until it is answered 200. The keys reload itself was not made. No setting turns delegated keys on yet."),
    e("dpop_liveness_stale", UNAVAILABLE_503, &[j(UNAVAILABLE, 503)], "The server cannot keep its liveness marker ahead of its clock (a database write fails), so it accepts no DPoP proof; retry later."),
    e("dpop_replay_cache_full", UNAVAILABLE_503, &[j(UNAVAILABLE, 503)], "Too many DPoP proofs are in flight; retry later."),
    e("dpop_required", &[r(401, "dpop_required")], &[j(UNAUTHORIZED, 401)], "The token is bound to a key, and no DPoP proof was sent or the `Authorization` header has the `Bearer` scheme and not `DPoP`; or the server takes only bound tokens (`[token] dpop = \"required\"`) and this one is not, or the request for one has no proof."),
    e("dpop_with_certificate_binding", &[r(400, "invalid_request"), r(401, "invalid_token")], &[j(UNAUTHORIZED, 401)], "A DPoP proof (or the `DPoP` scheme) came with a token that is bound to a TLS client certificate, or with a `POST /token` request whose new token is bound to one: a token has one binding."),
    e("duplicate_actor", BAD_REQUEST, NO_RPC, "The `actor` is already in the chain."),
    d("encryption_key_unavailable", UNAVAILABLE_503, &[j(UNAVAILABLE, 503), j(DENIED, 200)], "Customer-held encryption keys ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md)): a key that the stored values this request needs are sealed or looked up under cannot be used now, because the key service does not answer or refuses the server; retry after `Retry-After`. For a call, and for a token request, also because the key was withdrawn: the call is denied, and the denial is recorded with its header only while the key cannot be used. The answer to such a call says nothing else of it: whatever the policy or the limits said, the AuthZEN `context.diagnostics`, where it is given, is one fixed text, and the server's log says which call it was and what it would have been denied for, under the decision id. A single-use credential the request sent may be used up, and a sign-in to the console has to be started again. For a revocation by user, `detail` says whether leases may have been revoked. No server answers this yet: `[encryption]` is refused at start."),
    e("encryption_key_withdrawn", &[r(410, "encryption_key_withdrawn")], NO_RPC, "Customer-held encryption keys ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md)): the key service refuses the keys that the stored values this request needs are sealed or looked up under: they were withdrawn, disabled or destroyed. It works again once access to the key is given back, and never for a key that was destroyed. For a revocation by user, `detail` says whether leases may have been revoked. No server answers this yet: `[encryption]` is refused at start."),
    e("expired", CREDENTIAL, NO_RPC, "The credential has expired."),
    e("export_behind", &[r(409, "export_behind")], NO_RPC, "An `[[audit.export]]` sink has not delivered the records through the requested boundary, and its `max_lag_records` does not let the prune drop them."),
    e("ext_authz_ambiguous_body", NONE, &[j(INVALID_REQUEST, 400)], "A gateway forwarded a body with a duplicate member, two member names that differ only in case, or a number not written as it is read (`/ext-authz/v1/mcp/{server}`)."),
    e("ext_authz_batch_unsupported", NONE, &[j(INVALID_REQUEST, 400)], "A gateway forwarded a JSON-RPC batch, which `/ext-authz/v1/mcp/{server}` does not decide."),
    e("ext_authz_body_incomplete", NONE, &[j(INVALID_REQUEST, 403)], "A gateway did not send the whole body (`x-envoy-auth-partial-body` is not `false`)."),
    e("ext_authz_dpop_url_unset", NONE, &[j(UNAUTHORIZED, 401)], "A DPoP proof came through a gateway route whose `[[ext_authz]]` entry has no `dpop_url`."),
    e("ext_authz_unauthenticated", NONE, &[j(UNAUTHORIZED, 403)], "A request to `/ext-authz/v1/mcp/{server}` lacks the `[[ext_authz]]` entry's gateway secret."),
    e("forwarded_peer_not_trusted", &[r(403, "forwarded_peer_not_trusted")], NO_RPC, "A connection to the `[server.forwarded_client_cert]` listener came from an address that is not in `trusted_peers`; every request on it is refused, before routing."),
    e("guard_invalid", &[r(422, "guard_invalid")], NO_RPC, "A platform guard reload (`POST /admin/guard/reload`, only with tenancy on): the guard file does not parse, holds a policy that is nested more than 256 levels deep or has too many `is .. in` inside each other, a `permit`, a template or an `@obligation` annotation, takes more checks than `[tenancy] max_policy_checks`, or does not validate against the default tenant's schema. The guard in force is unchanged."),
    e("guard_unreadable", &[r(500, "server_error")], NO_RPC, "A platform guard reload (`POST /admin/guard/reload`, only with tenancy on): `[tenancy] guard_policies` cannot be read (missing, no permission, not a regular file, not text), leads into the tenants directory, changed while it was opened, or is not read within 5 s. The guard in force is unchanged."),
    e("hardlinks_unprotected", &[r(500, "server_error")], NO_RPC, "A tenants reload (`POST /admin/tenants/reload`, only with tenancy on): the Linux setting `fs.protected_hardlinks` is not 1 or cannot be read, and `[tenancy] allow_unprotected_hardlinks` is not set. No tenant was read and nothing changed. The server log says what to do."),
    e("id_jag_ceiling_empty", &[r(400, "invalid_scope")], NO_RPC, "An ID-JAG from an issuer with `[idps.id_jag_ceiling]`: its `resource`, `scope` and `authorization_details` claims leave nothing of the root grant (each names only what is unmapped, of an unknown type, or not in the grant)."),
    d("input_type_mismatch", NONE, DENY, "A call argument does not have the type the catalog declares."),
    e("invalid_agent", BAD_GRANT, NO_RPC, "The agent id of the token to mint is empty (an exchange's `actor`, or `agent` at `POST /admin/root-token`)."),
    e("invalid_capability", &[r(400, "invalid_grant"), r(400, "invalid_scope")], NO_RPC, "A requested capability is not one a call can have: a server or tool name that breaks the naming rules, or a malformed limit (sent with `error` `invalid_grant`); or a shorthand that is not `server:tool` (a form `scope` at `POST /token`, `capabilities` at `POST /admin/root-token`; sent with `error` `invalid_scope`)."),
    e("invalid_chain", &[r(400, "invalid_chain"), r(400, "invalid_request")], NO_RPC, "The chain in the body does not validate (`POST /admin/policies/evaluate`, or a PEP's unsigned chain at AuthZEN, sent with `error` `invalid_request`)."),
    e("invalid_client", BAD_CLIENT, NO_RPC, "Client authentication failed."),
    e("invalid_cursor", &[r(400, "invalid_cursor")], NO_RPC, "The paging cursor (or an AuthZEN search's `page.token`) is malformed or belongs to another list, order or query."),
    e("invalid_dpop_proof", &[r(401, "invalid_dpop_proof")], &[j(UNAUTHORIZED, 401)], "The DPoP proof does not verify, is replayed, or is for another key, method or URL."),
    e("invalid_grant", BAD_GRANT, NO_RPC, "The grant (subject token, lease, credential) is not valid."),
    e("invalid_host", &[r(400, "invalid_host")], NO_RPC, "The `Host` header is not a loopback name and `[server] public_url` is unset."),
    d("invalid_name", NONE, DENY, "The call's server or tool name breaks the naming rules. On the Postgres store the deny record names them without the character U+0000."),
    e("invalid_page", BAD_REQUEST, NO_RPC, "An AuthZEN search's `page` is not an object, its `token` not a string, or its `limit` not an integer of at least 1."),
    e("invalid_params", NONE, &[j(INVALID_PARAMS, 200)], "The JSON-RPC params of a decided method are not valid."),
    e("invalid_request", BAD_REQUEST, &[j(INVALID_REQUEST, 400)], "The request is malformed: a missing or invalid parameter or body."),
    e("invalid_scope", &[r(400, "invalid_scope")], NO_RPC, "A subject token whose own chain widens a hop or is deeper than `[issuer] max_depth`; a request that asks for more is `scope_exceeds_parent`, `chain_too_deep` or `scope_exceeds_grant`."),
    e("invalid_search_resource", BAD_REQUEST, NO_RPC, "An AuthZEN action search's `resource` names no MCP server (`resource.properties.server`, or a `resource.id` without `/`)."),
    e("invalid_subject", CREDENTIAL, NO_RPC, "The user subject of the root token to mint is empty, or, on the Postgres store, holds the character U+0000 (also at IdP intake). Also an ID token or ID-JAG whose `sub` is longer than 255 bytes, holds a control or invisible formatting character, or starts or ends with white space, at intake (400 `invalid_grant`) and at the approval routes (401 `invalid_token`)."),
    e("invalid_target", TARGET, NO_RPC, "The `resource` values (RFC 8707) at `POST /token` cannot go in a token: more than 64, or one over 2,048 bytes. Other refused `resource` values have their own `code` (`resource_unknown`, `resource_unavailable`, `resource_without_capability`, `resource_exceeds_parent`)."),
    e("invalid_token", &[r(401, "unauthorized"), r(400, "invalid_token")], &[j(UNAUTHORIZED, 401)], "The token is malformed, not issued here, or does not verify."),
    e("jwks_unavailable", &[r(503, "temporarily_unavailable"), r(401, "invalid_token")], NO_RPC, "The issuer's keys cannot be fetched; retry later."),
    e("key_ceiling_unrecorded", &[r(503, "temporarily_unavailable")], NO_RPC, "A keys reload on the leader of a cluster (experimental Postgres store) drops an audit key, and the ceiling of that key (`audit_key_ceilings`) could not be stored, so the reload was not applied: the keys in force are unchanged. Retry; the cause is in the server log."),
    e("key_duplicate", &[r(422, "key_duplicate")], NO_RPC, "A keys reload: two of the key files hold the same key (the signing key listed in `previous_key_paths` too, or a retired key twice, also once there and once in `previous_audit_key_paths`), or a file of `previous_audit_key_paths` holds another version of the issuer key, which the key service lists; the message names the files and the `kid`. What is wrong with a file of `previous_audit_key_paths` refuses a start too. The keys in force are unchanged."),
    e("key_file_delegated", &[r(422, "key_file_delegated")], NO_RPC, "A keys reload: a file of `[issuer] previous_key_paths` or `previous_audit_key_paths` (or a retired version in Vault or Google Cloud KMS) holds a key that was a delegated token key of this server. Such a key is trusted for the time of its certificate only, and never for the audit log, so it can never be a retired issuer key; the message names its `kid`. The keys in force are unchanged. A start is refused for the same reason."),
    e("key_file_invalid", &[r(422, "key_file_invalid")], NO_RPC, "A keys reload: a key file holds no Ed25519 key of the kind wanted (a key of another type or curve, a public key as the signing key, no PEM block, a damaged one); the message names the file, never its content. With tenancy on, also a tenant's key file, or its `previous/`, that its group or others may change, that an account other than the server's or root owns, or that is not a regular file. The keys in force are unchanged."),
    e("key_file_unreadable", &[r(422, "key_file_unreadable")], NO_RPC, "A keys reload: a key file named in `[issuer]` cannot be read (missing, no permission, not text), or the key files are not read within 10 s; the message names the file, or the files (for a tenant and the platform chain, their directory under `<keys>`). With tenancy on, also a tenant's key directory that its group or others may change, or that an account other than the server's or root owns. The keys in force are unchanged."),
    e("keys_config_invalid", &[r(422, "keys_config_invalid")], NO_RPC, "A keys reload: the config file does not parse, sets none of `[issuer] private_key_pem_path`, `[issuer.vault]`, `[issuer.gcp_kms]` and `[issuer.pkcs11]` (a reload never generates a key), or sets more than one. The keys in force are unchanged."),
    e("keys_reload_drops_audit_key", &[r(422, "keys_reload_drops_audit_key")], NO_RPC, "A keys reload would leave out of the verifying keys a key that signed an audit checkpoint or anchor the log holds, or that signs them now, so `audit verify` would fail; refused unless `allow_drop_audit_key` is sent. For a tenant on the leader of a cluster on Postgres (tenancy on) that flag alone is refused too: dropping a key of a tenant's audit chain is not available there yet. Only a key that must go at once, such as a stolen one, goes with `allow_hold_unjudged` beside it; what it signed in the chain then no longer verifies, and when it signed the newest prune anchor, later prunes of the chain are refused until the key is back among the tenant's retired keys. Also a tenant's keys reload (with tenancy on) that leaves out the key that signed the newest prune anchor over the tenant's `tenant.import` record, whether or not that prune has deleted its rows yet: no flag overrides that one, since the tenant would be held without the key, and no flag lets you choose that hold. Keep the old key among the tenant's retired keys until a later prune has stored an anchor signed with a key that stays. The keys in force are unchanged."),
    e("keys_reload_drops_current", &[r(422, "keys_reload_drops_current")], NO_RPC, "A keys reload names a new signing key and leaves the current one out of `previous_key_paths`, so every token it signed would stop verifying at once; refused unless `allow_drop_current` is sent. The keys in force are unchanged."),
    e("keys_reload_drops_reference_key", &[r(422, "keys_reload_drops_reference_key")], NO_RPC, "A tenant's keys reload on Postgres (tenancy on) would drop a key while the newest checkpoint of the tenant's chain in the sink, or a checkpoint of the chain not yet delivered to the sink (the sink's queue ships it as it was signed), does not verify under the new keys, or while the sink cannot be read, whatever `allow_drop_audit_key` says: the chain could not be judged against the sink at the next takeover, restart or reconnect, and the tenant would be held with no keys for good. Keep the key that signed that checkpoint among the tenant's retired keys until a checkpoint signed with a key that stays has reached the sink, then reload again. Or, for a key that must go at once (a stolen one while the sink is down), send `allow_hold_unjudged`: the key goes, the tenant is held with no keys until a tenants reload judges its chain, and the record in the tenant's chain says so. A sink that cannot be read is named as such, without its address (that is in the server log). The keys in force are unchanged; the refusal is audited as a `deny` in the tenant's chain."),
    e("keys_signer_failed", &[r(422, "keys_signer_failed")], NO_RPC, "A keys reload with `[issuer.vault]`, `[issuer.gcp_kms]` or `[issuer.pkcs11]`: the external signer could not be used (the section is invalid; there is no token or PIN to sign in with; Vault, Google Cloud KMS or the HSM cannot be reached or refuses it; the HSM's module is not the one named, or another one was loaded before; the key is not the Ed25519 key and version asked for; the self-test signature failed; or all of it took longer than 20 s, or 10 s for the Vault key of a tenant or of the platform chain). The keys in force are unchanged."),
    d("label_error", NONE, DENY, "The call's result could not be recorded, so it is withheld. Also the answer to a request that got no decision, such as a list request, when the upstream's error to it could not be recorded; then there is no `decision_id`."),
    d("lease_error", NONE, &[j(UNAUTHORIZED, 401), j(DENIED, 200)], "The lease store could not be read (fail closed)."),
    d("lease_expired", BAD_GRANT, LEASE, "A lease of the chain has expired (at `POST /token` and `POST /token/renew`, an ancestor lease of the token)."),
    d("lease_revoked", &[r(409, "lease_revoked"), r(400, "invalid_grant")], LEASE, "A lease of the chain (at `POST /token` and `POST /token/renew`, the token's own lease or an ancestor's), or the one an approval is bound to, has been revoked."),
    d("lease_unknown", BAD_GRANT, LEASE, "A lease of the chain is unknown to the lease store (fail closed); at `POST /token` and `POST /token/renew`, the token's own lease or an ancestor's."),
    d("limit_arg_invalid", NONE, DENY, "The call lacks an argument a run limit counts, or has a value it cannot count."),
    e("limit_conflict_at_root", &[r(400, "invalid_scope")], NO_RPC, "The hop-0 request (an IdP credential at `POST /token`, or `POST /admin/root-token` when `[[root_grants]]` is set) has a capability under one or more limited capabilities of the root grant or of the ID-JAG's claims (each covers its calls), and their limits, or its own and theirs, set one kind of limit on different arguments, which one capability cannot carry together; ask for a capability fewer of them cover. A conflict with the request's own limit is `scope_exceeds_grant` (or `scope_exceeds_id_jag`) instead when attenuation clamps the capability to the limited capability it conflicts with (SR-132)."),
    e("limit_split_at_root", &[r(400, "invalid_scope")], NO_RPC, "The hop-0 request (an IdP credential at `POST /token`, or `POST /admin/root-token` when `[[root_grants]]` is set) has two capabilities under the same limited capability of the root grant or of the ID-JAG's claims (it covers the calls of both, whether or not it is the one each takes its limits from); ask for one capability with a `one_of` or wider constraint instead."),
    e("malformed_client_auth", BAD_CLIENT, NO_RPC, "The HTTP Basic credentials are malformed."),
    e("malformed_message", NONE, &[j(INVALID_REQUEST, 400), j(INVALID_REQUEST, 200)], "A message a client sent to `/mcp/{server}` or a gateway sent to `/ext-authz/v1/mcp/{server}` is not well-formed JSON-RPC 2.0: not an object (a batch inside a batch, a batch member that is a string), `jsonrpc` not `\"2.0\"`, a `method` that is no string, an `id` that is an object, an array or a boolean, a `notifications/*` method with an `id` that is not `null`, or neither a request nor a response with exactly one of `result` and `error`; at the gateway route also a top-level member JSON-RPC does not define. A single message is answered with `400`, a batch member in the batch's `200`."),
    e("malformed_request", BAD_REQUEST, NO_RPC, "The token request is missing a field or has an invalid one (at `POST /token`, also a body that is not JSON or a well-formed form)."),
    e("malformed_token", CREDENTIAL, NO_RPC, "The credential is not a well-formed JWT, or its header has `crit` (this server understands no JWS extension)."),
    e("may_act_control_character", BAD_REQUEST, NO_RPC, "A requested `may_act` entry holds a control character (U+0000 to U+001F, U+007F to U+009F)."),
    e("may_act_exceeds_grant", BAD_REQUEST, NO_RPC, "`may_act` names agents the grant does not allow."),
    e("missing_claim", CREDENTIAL, NO_RPC, "The credential lacks a required claim (for an ID token also one that `[[idps]] id_token_required_claims` lists), or its `exp`, `iat`, `nbf` or `auth_time` is not a number."),
    e("missing_kid", CREDENTIAL, NO_RPC, "The credential names no `kid`."),
    e("missing_token", BEARER, &[j(UNAUTHORIZED, 401)], "No credential was sent."),
    e("multiple_client_auth", BAD_REQUEST, NO_RPC, "Client credentials were sent in more than one way (HTTP Basic and the body, or a secret and a client assertion)."),
    e("no_agents_configured", BAD_CLIENT, NO_RPC, "No `[[agents]]` are configured, so no agent can authenticate."),
    e("no_capabilities_requested", BAD_REQUEST, NO_RPC, "The token request (`POST /token`, `POST /admin/root-token`) asks for no capability (for a Workload Authorization Grant: and is not a bare `resource` with no `scope` or `authorization_details`)."),
    e("no_encryption_keys", &[r(404, "not_found")], NO_RPC, "This tenant has no encryption keys, so there is no key bundle to give (`GET /admin/encryption/keys`) and no key to wrap again (`POST /admin/encryption/rewrap`): its audit log and its values are in the clear. Every tenant of a released server: `[encryption]` is refused at start."),
    e("no_lifetime_left", BAD_REQUEST, NO_RPC, "The new token would expire immediately: a cap on its lifetime (the actor token's `exp`, or the `notAfter` of the TLS client certificate it is bound to) leaves under a second."),
    e("no_peps_configured", BAD_CLIENT, NO_RPC, "No `[[peps]]` are configured, so no PEP can authenticate."),
    e("no_root_grant", &[r(403, "no_root_grant"), r(400, "invalid_scope")], NO_RPC, "No `[[root_grants]]` entry covers the agent and user."),
    e("not_found", &[r(404, "not_found")], NO_RPC, "The resource does not exist, or is not visible to the caller."),
    e("not_leader", UNAVAILABLE_503, &[j(UNAVAILABLE, 503), j(UNAUTHORIZED, 200)], "This node does not lead the cluster (experimental Postgres store): a standby, a node past its self-fence, one the database found deposed, or a new leader whose takeover reload failed. Every route but the probes, `/leaderz` and the public metadata answers so; retry after `Retry-After`, and route on `/leaderz`."),
    e("not_yet_valid", CREDENTIAL, NO_RPC, "The credential is not valid yet."),
    e("one_of_too_long", &[r(400, "invalid_scope")], NO_RPC, "A requested capability (an exchange, a hop-0 request, `POST /admin/root-token`) has a `one_of` constraint with more than 1,024 values."),
    e("operators_invalid", &[r(422, "operators_invalid")], NO_RPC, "The reloaded `[[admin.operators]]` list is not TOML or breaks a startup rule; the operators in force are unchanged."),
    e("operators_no_admin", &[r(422, "operators_no_admin")], NO_RPC, "The reloaded `[[admin.operators]]` list would leave no unexpired credential with role `admin`; the operators in force are unchanged."),
    e("overloaded", UNAVAILABLE_503, &[j(UNAVAILABLE, 503)], "`[limits] max_in_flight` requests are already running, or, with tenancy on, a tenant has all of its share in use (of requests in flight, of admin calls, of places in the audit writer's queue or of Postgres connections), or the tenants together have all they may use ([Each tenant's share](config.md#each-tenants-share)), or, for an export with `open=true`, as many opened copies as may run at once are, or, for `GET /admin/encryption/keys`, as many key bundles as may be given out at once are, or the identity provider's listener (`[admin_ui.scim]`) has 64 calls at once, or a change of its accounts or groups waited too long for the others in front of it, or too many look-ups of console sessions are waiting ([sessions](#console-sign-in)), or the body is a long one and there is no room for it beside the other long ones ([`max_body_values`](config.md#limits)). Nothing was done; retry after `Retry-After`. Once customer-held encryption keys can be turned on ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md)), also a search of the audit log by `subject`, `agent`, `server` or `tool`, or a view of one entry, that got no turn to ask the key service for keys within 5 seconds, because other reads of the log were asking; `detail` says so."),
    e("parse_error", NONE, &[j(PARSE, 400)], "The body is not JSON."),
    e("platform_chain_not_ready", UNAVAILABLE_503, NO_RPC, "With tenancy on: a platform chain route (`/admin/platform/audit/*`, `POST /admin/platform/keys/reload`) on a node that does not hold the platform chain yet: the store is not enabled for tenancy as this node read it, or the node has no platform key. Nothing is read or changed. Retry, or ask the leader."),
    e("platform_keys_swap_failed", &[r(500, "platform_keys_swap_failed")], NO_RPC, "With tenancy on: `POST /admin/platform/keys/reload` passed its checks and wrote its record, then the store failed as the new keys were put in force. The signer and the verifying keys in force before are each put back when the store allows it, and the message says which were: without the signer the platform chain writes nothing until it has one, and without the verifying keys it may trust its signing key alone. A checkpoint the new key signed between the swap's steps stays in the platform chain: keep the new key in the platform key's files until a reload succeeds. Reload again, or restart the node. A `deny` record with this reason is written to the platform chain after the reload's record, not always right after it (other records may come between), and not at all while the platform chain cannot take a record (with no signer); a `deny` that is not written is logged. The cause is in the server log."),
    d("policy_cost_exceeded", NONE, DENY, "The policies whose scope takes the call's action would cost more than the bound of one decision on arguments of this size: a `like` with a `*`, or a comparison of sets, reads a long argument again and again. The message has the figure and the bound. See [What a call may cost](../guides/writing-policies.md#what-a-call-may-cost)."),
    d("policy_deny", NONE, DENY, "The Cedar policy denies the call."),
    d("policy_error", NONE, DENY, "The call could not be evaluated safely (fail closed)."),
    e("policy_invalid", &[r(422, "policy_invalid")], NO_RPC, "The policy set does not parse or validate, a policy in it is nested more than 256 levels deep or has too many `is .. in` inside each other, or, with tenancy on, the set takes more checks than `max_policy_checks` ([how it is counted](../guides/writing-policies.md#the-platform-guard-tenancy))."),
    e("policy_too_large", &[r(422, "policy_too_large")], NO_RPC, "With tenancy on: a policy reload (the default tenant's, a tenant's, or the platform guard's) whose file is larger than `[tenancy] max_policy_bytes` (or the tenant's own lower cap), and `GET /admin/policies/check` of such a file. It is refused before it is parsed, and what was in force stays in force."),
    e("prune_archive_mismatch", &[r(409, "prune_archive_mismatch")], NO_RPC, "The archive a prune request describes (`from`, `through_hash`) is not the prefix the prune removes, or not the one a repeated prune was made with."),
    e("prune_conflict", &[r(409, "prune_conflict")], NO_RPC, "The log was already pruned through this seq with another archive digest."),
    e("prune_disabled", &[r(409, "prune_disabled")], NO_RPC, "`[audit.retention] prune` is `\"off\"`: the audit log is not pruned."),
    e("prune_in_progress", &[r(409, "prune_in_progress")], NO_RPC, "The rows of an earlier prune are still being deleted."),
    e("prune_live_run", &[r(409, "prune_live_run")], NO_RPC, "A run still in the lease registry has entries at or below the requested boundary."),
    e("prune_not_at_checkpoint", &[r(409, "prune_not_at_checkpoint")], NO_RPC, "The requested boundary is not a signed checkpoint that matches the log."),
    e("prune_too_large", &[r(409, "prune_too_large")], NO_RPC, "The prune would delete more entries than one prune may on Postgres; prune through an earlier boundary first (the plan names one)."),
    e("prune_too_recent", &[r(409, "prune_too_recent")], NO_RPC, "The entry at the requested boundary is younger than `[audit.retention] min_age_seconds`."),
    e("rate_limited", &[r(429, "rate_limited")], &[j(TOO_MANY, 429)], "A rate limit is used up; retry after `Retry-After`."),
    e("reload_unavailable", &[r(409, "reload_unavailable")], NO_RPC, "The policy, the admin operators, the agents and peps, the issuer keys or the TLS certificate cannot be reloaded in this configuration (no policy file; a server not started from a config file; no `[server.tls]`). With tenancy on, also the platform guard without `[tenancy] guard_policies`, and a tenant's policies when the tenant has no policy file."),
    e("replay_cache_full", UNAVAILABLE_503, NO_RPC, "Too many single-use credentials are in flight; retry later."),
    e("replay_store_unavailable", UNAVAILABLE_503, NO_RPC, "The use of a single-use credential could not be recorded, so it is refused (fail closed); retry later."),
    e("replayed", BAD_GRANT, NO_RPC, "The credential or delegation was already used."),
    e("request_timeout", &[r(408, "request_timeout"), r(503, "temporarily_unavailable")], NO_RPC, "The body did not arrive in time (408), or the route did not answer in time (503)."),
    e("request_too_large", &[r(413, "request_too_large")], &[j(INVALID_REQUEST, 413)], "The request body is over the size limit, or has more JSON values than [`[limits] max_body_values`](config.md#limits)."),
    e("reserved_agent", BAD_REQUEST, NO_RPC, "The `actor` is the reserved agent `attenuo`."),
    e("reserved_subject", &[r(400, "invalid_request"), r(400, "invalid_grant")], NO_RPC, "The subject is reserved."),
    e("resource_exceeds_parent", TARGET, NO_RPC, "An exchange names a `resource` the subject token is not bound to: a child keeps or narrows its parent's resources (ADR-0032)."),
    d("resource_mismatch", NONE, &[j(UNAUTHORIZED, 401)], "The token is bound to resources (RFC 8707, ADR-0032) and the MCP endpoint it was sent to, or the server an AuthZEN or gateway decision is for, is not one of them."),
    d("resource_required", NONE, &[j(UNAUTHORIZED, 401)], "`[token] resource_indicators = \"required\"` and the token is bound to no resource: get one with `resource` set to the endpoint's URL."),
    e("resource_unavailable", TARGET, NO_RPC, "A `resource` was sent to `POST /token`, and this server binds no token to a resource: `[token] resource_indicators = \"off\"`, or OAuth discovery is off (`[oauth_discovery]`, `[server] public_url`), so no endpoint has a canonical URL."),
    e("resource_unknown", TARGET, NO_RPC, "A `resource` at `POST /token` is not the URL of an MCP endpoint of this server (`[server] public_url` followed by `/mcp/{name}` of an `[[upstreams]]` entry, exactly)."),
    e("resource_without_capability", TARGET, NO_RPC, "A `resource` at `POST /token` names an MCP endpoint whose server the new token holds no capability for."),
    e("rewrap_in_progress", &[r(409, "rewrap_in_progress")], NO_RPC, "The keys of the store are being wrapped again by another call on this server (`POST /admin/encryption/rewrap`): ask again when that one has answered."),
    e("scope_exceeds_grant", &[r(400, "invalid_scope")], NO_RPC, "The hop-0 request (an IdP credential at `POST /token`, or `POST /admin/root-token`) asks for more than the root grant allows."),
    e("scope_exceeds_id_jag", &[r(400, "invalid_scope")], NO_RPC, "An ID-JAG from an issuer with `[idps.id_jag_ceiling]`: the request is within the root grant but asks for more than the ID-JAG's own claims allow."),
    e("scope_exceeds_parent", &[r(400, "invalid_scope")], NO_RPC, "An exchange asks for more than the subject token holds."),
    e("scope_exceeds_wag_ceiling", &[r(400, "invalid_scope")], NO_RPC, "A Workload Authorization Grant (`[[wag_issuers]]`, experimental): the request asks for more than the entry's `capabilities` (cut down to the servers of its `resource`, when it names any) allow."),
    e("server_error", &[r(500, "server_error")], NO_RPC, "An internal error; the cause is in the server log only."),
    e("session_mismatch", NONE, &[j(DENIED, 403)], "The `Mcp-Session-Id` belongs to another principal."),
    e("session_registry_full", NONE, &[j(UNAVAILABLE, 503)], "No free session slot (`[proxy] max_sessions`)."),
    e("session_unknown", NONE, &[j(INVALID_REQUEST, 404)], "The `Mcp-Session-Id` is not bound at this upstream; start a new session."),
    e("signer_message_too_large", &[r(400, "invalid_scope"), r(500, "server_error")], NO_RPC, "What was to be signed is longer than the external signer that holds the issuer key signs, so nothing was signed. 400: the token asked for would be too long; ask for fewer or shorter capabilities, or a shorter chain. 500: a message of the server's own, such as an audit checkpoint. Vault has no such limit, so `[issuer.vault]` never answers it. Google names no limit for Ed25519; with `[issuer.gcp_kms]` it means that Google refused the message as too long, or as invalid when it was longer than any it had signed for this server. For an HSM it is `[issuer.pkcs11] max_message_bytes`, or the HSM's own refusal."),
    e("signer_unavailable", UNAVAILABLE_503, &[j(UNAVAILABLE, 503)], "The external signer that holds the issuer key (`[issuer.vault]`, `[issuer.gcp_kms]` or `[issuer.pkcs11]`) gave no usable signature (unreachable, too slow, asked too often, refused the token or the PIN, or answered with a signature that does not verify), or `max_signatures_per_second` left no slot to ask it, or an HSM was too far behind to be asked in time, so nothing was signed: no token, approval token or audit checkpoint, and the request's audit record was not written; retry after `Retry-After`, a token request with a new client assertion if it carried one. `GET /admin/audit/checkpoint` answers it when the checkpoint signer gave no checkpoint within the signing budget (2500 ms). On `/mcp/{server}` (JSON-RPC), the statement of who the user is could not be signed, so the user's credential for the upstream could not be had and nothing was sent there ([ADR-0046](../decisions/0046-per-user-upstream-credentials.md))."),
    e("sink_behind", &[r(409, "sink_behind")], NO_RPC, "The checkpoint sink is degraded or has not delivered the checkpoint at the requested boundary."),
    e("step_up_required", &[r(401, "step_up_required")], NO_RPC, "A console session asked for a step-up action (the reloads, budget refunds, the audit prune, revocation of leases by selector, revocation of console sessions, an approval grant; see [Step-up](#step-up)) while its sign-in at the identity provider is older than `step_up_max_age_seconds`, has no `auth_time`, or lacks `step_up_acr`. The `step_up` member says where to start a step-up. An admin bearer never gets it."),
    e("tenant_audit_key_replaced", &[r(422, "tenant_audit_key_replaced")], NO_RPC, "With tenancy on, on SQLite: the newest checkpoint of a tenant's audit chain does not verify under the keys read for the tenant, or one of those keys is listed in `[tenancy] dropped_audit_kids`. A start and a tenants reload leave such a tenant with no keys and its chain as it was: its routes answer `404 tenant_unknown`, its keys reload too, and the log line has this code and names the cause and the `kid`s. The other tenants are served. When a key read for the tenant is listed, take the key's file away and reload the tenants, or take the entry away and restart. When the log line says that the store was changed or damaged, restore it from a backup. Otherwise put the old key back among the tenant's retired keys and reload the tenants (`POST /admin/tenants/reload`). If that key must not be trusted any more, list its `kid` in `[tenancy] dropped_audit_kids` and restart. A keys reload of the tenant answers this code only for a key that is listed there, and the keys in force are unchanged."),
    e("tenant_chain_unjudged", UNAVAILABLE_503, NO_RPC, "With tenancy on, on the Postgres store: the keys read for a tenant are not put in force, because its audit chain could not be judged against the rollback reference under them (the chain was found rolled back, its newest checkpoint in the sink does not verify under them whether a reference is required or not, or the check could not be made, or the node's database connection was opened again after the chain was judged: reload once more). This is judged at a start, a tenants reload and a takeover (for a tenant whose keys changed or that the check held), and at the keys reload of a tenant with no keys; a reconnect of the lease's database connection that cannot judge a chain takes the tenant's keys away too. Only that keys reload answers this code, with a general text (the cause is in the server log). A tenant with no keys has no routes, so only a reload under way when the tenant lost its keys reaches it; otherwise the code is the reason the tenant has no keys, in the server log. Nothing changes; the tenant keeps no keys and fails closed, and a later reload judges it again. When the sink's newest checkpoint of the chain is signed with a key the tenant's key files no longer hold, no reload can pass: put that key back among the tenant's retired keys (`previous/` in its key directory) and reload the tenants. A keys reload never drops such a key (`keys_reload_drops_reference_key`). A rollback found this way stops the node leading and gives the lease up, as a takeover's check does."),
    e("tenant_chain_unkeyed", UNAVAILABLE_503, NO_RPC, "With tenancy on: the keys read for a tenant were not put on its audit chain, because the store failed or does not serve the chain, so the tenant is held with no keys: with them it would be served with a chain nothing signs. This can happen wherever a tenant gets keys: a start, a tenants reload, a takeover and the tenant's own keys reload. Only that keys reload answers this code, with a general text; otherwise the code is the reason the tenant has no keys, in the server log with the cause. The tenant's routes answer `404 tenant_unknown`, its keys reload too. Once the store works again, reload the tenants (`POST /admin/tenants/reload`)."),
    e("tenant_chain_unsigned", &[r(409, "tenant_chain_unsigned")], NO_RPC, "`POST /admin/tenants/{tenant}/retire` (only with tenancy on): no checkpoint and no anchor of the tenant's own keys covers any part of its audit chain. After a retire nothing could show which keys the chain had, so the name could never be served again. Nothing changed. To have the chain signed, enable the tenant and disable it again, with a tenants reload after each; to retire it all the same, send `\"accept_unsigned\": true`."),
    d("tenant_changed", UNAVAILABLE_503, &[j(UNAVAILABLE, 503), j(UNAUTHORIZED, 200), j(DENIED, 200)], "An MCP request or open stream of a tenant other than the default (with tenancy on, `/t/{tenant}/mcp/{server}` and `/t/{tenant}/ext-authz/v1/mcp/{server}`): the tenant's state it was served from is no longer the one the tenant is served from (a tenants reload changed its files, its keys entry was made anew, a guard reload or its own policy reload put another engine in force, or it was disabled or removed). An open stream ends at its next re-check. A call that was authenticated on the old state and reaches its decision, or its forward, after the state was replaced is denied (`-32003`) with a deny record (for a call already allowed, a follow-up deny record naming the allow). Also the `reason` of an AuthZEN evaluation of such a tenant (`decision: false`), with the same records. Also `503 temporarily_unavailable` of a request to such a tenant's `/t/{tenant}/token`, `/t/{tenant}/token/renew`, `POST /t/{tenant}/approvals/{id}`, `POST /t/{tenant}/access/v1/search/action` or an admin route that reads a body: the state was replaced after the request was authenticated or while its body was read, and is no longer the one in force where the step would commit. Nothing was issued, decided or changed. Send the request again, with a new client assertion, DPoP proof or approver's ID token if it had one; a tenant that is served no more answers `404 tenant_unknown`. Retry: the new state knows none of the old state's sessions, so an MCP client starts a new session. Also of `POST /t/{tenant}/admin/connections/delete`, when it happened while the delete ran, so more may be left: send the call again."),
    e("tenant_files_changed", &[r(409, "tenant_files_changed")], NO_RPC, "A tenant's policy reload (`POST /t/{tenant}/admin/policies/reload`, only with tenancy on): a file of the tenant other than its policy file changed since its last tenants reload, the tenant's files cannot be read, its policy file is another file of the tenant too, or a file, the policy file as well, was replaced or removed or grew while the reload read it. When only the policy file changed, send the reload again. Else run a tenants reload (`POST /admin/tenants/reload`) instead; it refuses the tenant too until the policy file is a file of its own. Nothing changed."),
    e("tenant_files_not_read", UNAVAILABLE_503, NO_RPC, "With tenancy on: a tenant's policy reload (`POST /t/{tenant}/admin/policies/reload`) did not get the tenant's files in time: each read of them has 5 s, and all of one reload 10 s. The policies in force are unchanged; the refusal is recorded as a `deny` in the tenant's chain. The reload may be sent again after `Retry-After`; when two earlier reads of the tenant's files have not ended, it is refused at once. The files are on a disk or a mount that does not answer, which the operator of the server has to look at."),
    e("tenant_import_mismatch", &[r(422, "tenant_import_mismatch")], NO_RPC, "With tenancy on, a tenant brought in from another store: its audit chain, its import marker and its two `tenant.import` records do not agree (the marker is not the one `[tenancy.imports.<tenant>]` pins, or is gone while a pin names it, or does not read or names another head, or a record at the marker's place is not the one it names, or is gone with no prune anchor over it that verifies under the tenant's keys, or the newest prune anchor over it does not verify under them, whether or not that prune has deleted its rows). A keys reload of the tenant, while it is still served, answers it and holds the tenant with no keys (the answer says so, and its record is a `deny` in the platform chain). A start, a tenants reload and a takeover leave the tenant with no keys: its routes answer `404 tenant_unknown`, its keys reload too, and the code is in the server log with what differs. When the tenant's key files no longer hold the key that signed the newest anchor over the record, the log line names that key: put it back among its retired keys and reload the tenants. Serving does not repair any other cause: look at the store and its backups."),
    e("tenant_import_pending", UNAVAILABLE_503, NO_RPC, "With tenancy on, a tenant brought in from another store: the two `tenant.import` records its import needs could not be read or written. A keys reload of the tenant, while it is still served, answers it, also when the store failed as the import was read under the keys in force: the keys in force are unchanged, or the tenant is held if the answer says so. A tenant is served only once both records are written: the node that leads writes them at a start, a takeover and a tenants reload. Until then the tenant has no keys, its routes answer `404 tenant_unknown`, its keys reload too, the code is in the server log, and its chain takes no other record. Once the store works again, reload the tenants (`POST /admin/tenants/reload`)."),
    e("tenant_import_unpinned", &[r(422, "tenant_import_unpinned")], NO_RPC, "With tenancy on, a tenant brought in from another store: the store holds an import marker for it and the platform's config does not pin that marker (`[tenancy.imports.<tenant>] marker`), so nothing outside the store says that it is the one the import wrote. A keys reload of the tenant, while it is still served, answers it and holds the tenant with no keys (the answer says so, and its record is a `deny` in the platform chain). A start, a tenants reload and a takeover leave the tenant with no keys: its routes answer `404 tenant_unknown`, its keys reload too, and the code is in the server log. The other tenants are served. Add the lines `attenuo tenant import` printed to the config of every node and restart it."),
    e("tenant_import_unrecorded", &[r(422, "tenant_import_unrecorded")], NO_RPC, "With tenancy on: a tenant's audit chain holds records of another store but the store has no import marker for it and the config pins none, so nothing says where they came from. A keys reload of the tenant, while it is still served, answers it and holds the tenant with no keys (the answer says so, and its record is a `deny` in the platform chain). A start, a tenants reload and a takeover leave the tenant with no keys: its routes answer `404 tenant_unknown`, its keys reload too, and the code is in the server log."),
    e("tenant_key_imported", &[r(422, "tenant_key_imported")], NO_RPC, "With tenancy on, a tenant brought in from another store: a key read for it signed the store it came from. That key vouches for the imported records only: it signs nothing of the tenant's, and verifies none of its tokens. A keys reload of the tenant answers it, and the keys in force are unchanged. A start, a tenants reload and a takeover leave the tenant with no keys, and the code is in the server log. Give the tenant a signing key of its own, and keep the source's keys out of its key files."),
    e("tenant_key_shared", &[r(422, "tenant_key_shared")], NO_RPC, "A keys reload with tenancy on: a key read for a tenant has the `kid` of one of the platform's keys (its verifying keys, or a key the store's own audit chain signs with or trusts, a dropped key kept under a ceiling among them) or of another tenant's; or, at `POST /admin/keys/reload`, a new key of the default tenant has the `kid` of a tenant's key or of the platform chain's key. A tenant signs and verifies with keys of its own only, the default tenant with none of another tenant's or of the platform chain's. The message names the `kid`, and names the other tenant only to the platform's admin. For a key of a store that a tenant was imported from, the message names neither: both are in the server log. The keys in force are unchanged, or the tenant is held with no keys if the answer says so (its chain was refused a key another chain still holds). A tenant whose key is refused this way when it is first loaded, or at a takeover, has no keys and fails closed. When two tenants hold the same `kid`, the one tenant that signs with it keeps it and a tenant that only lists it among its retired keys is refused it (all its keys, not only that one); with no signer, or two, each is refused. A tenant's keys reload is settled against every other enabled tenant's keys, those of tenants with none in force read for it: one that signs with a key another tenant with keys in force lists takes it from that tenant, which then has no keys, and one that would leave a `kid` with no single signer is refused. It changes no other tenant's keys."),
    e("tenant_keys_not_in_force", &[r(422, "tenant_keys_not_in_force")], NO_RPC, "With tenancy on, on the leader of a cluster on Postgres: the digests in force name the last keys of a tenant that has none now: the tenant was disabled or removed, or this node could not read its keys when it took over (a key file that cannot be read, or not in time). Keys read for it later whose digest is not that one are not put in force: a tenants reload leaves the tenant with no keys (this code is then the reason, in the server log) and makes no key for it, and a keys reload of the tenant is refused with it (audited as a `deny` in the tenant's chain). Put back the key files the last leader used, then reload the tenants; or, for keys changed on purpose, have a node take over with `--accept-cluster-digests`, as for any file that differs from the digests in force. Nothing changes."),
    e("tenant_keys_unsettled", UNAVAILABLE_503, NO_RPC, "With tenancy on: a tenant's keys reload must settle its keys against the keys of every other enabled tenant, those with no keys in force read for it, and one of those reads was not done in time (a slow Vault). A tenants reload might read that key in time and find a claim on the same `kid`, so the reload is refused for now rather than settled without it; send it again. The message names no other tenant (the server log does). The keys in force are unchanged; the refusal is audited as a `deny` in the tenant's chain."),
    e("tenant_mismatch", BAD_GRANT, NO_RPC, "The ID-JAG's `tenant` is not the `[[idps]] tenant` of its issuer, or a Workload Authorization Grant's tenant claim names no `[[wag_issuers]]` entry of its issuer."),
    e("tenant_name_retired", &[r(409, "tenant_name_retired")], NO_RPC, "`POST /admin/tenants/{tenant}/retire` (only with tenancy on): the name is retired already, by its row or, on SQLite, by the records of an earlier retire whose row was left behind (that row is then put right); this request retired nothing. The same code is in a tenant's `last_error` when a start or a tenants reload refuses its directory because its name was retired: the message lists what serving the name again would take over and the confirmation that `[tenancy] reuse_names` needs."),
    e("tenant_names_unavailable", &[r(500, "server_error")], NO_RPC, "With tenancy on: a tenants reload, or `POST /admin/tenants/{tenant}/retire`, could not read or write the tenant names it checks. The reload or the retire was not made, but the name rows and the records of a served-again name the guard wrote before the failure stay (they follow the recorded act). A retire that wrote its records but could not change the name's row answers this too: on SQLite the next start or tenants reload that finds the tenant's directory, or the next retire of the name, reads the records back and retires the name. The cause is in the server log."),
    e("tenant_not_disabled", &[r(409, "tenant_not_disabled")], NO_RPC, "`POST /admin/tenants/{tenant}/retire` (only with tenancy on): the last tenants reload found the tenant's directory enabled, or its files did not load. Only a tenant that is disabled (`enabled = false` in its `tenant.toml`, its files loading) or has no directory is retired. Nothing changed."),
    e("tenant_quota_exceeded", &[r(429, "tenant_quota_exceeded")], NO_RPC, "With tenancy on, a tenant already holds as many live leases as its `max_live_leases` (a token issued on `/t/{tenant}/token`, or a renewal on `/t/{tenant}/token/renew` of a lease that has expired) or as many pending approvals as its `max_pending_approvals`; nothing was written. The count is read from the database, so it falls as leases expire or are revoked and as approvals are decided or expire. A gated call that finds the approvals quota full is denied `approval_required` with no approval to grant and the diagnostic `tenant_quota_exceeded`. A refused token exchange or renewal is a `deny` record with this reason (see [Token](#token)). The default tenant has no quota."),
    e("tenant_retire_unknown", &[r(409, "tenant_retire_unknown")], NO_RPC, "`POST /admin/tenants/{tenant}/retire` (only with tenancy on): the store did not confirm an earlier retire of the name, so its outcome is not known, and no tenants reload has come into force since. It is the answer whatever the name's row in the store says. Run `POST /admin/tenants/reload` first; then the name is retired, or the call can be made again. This request retired nothing. The same code is in the tenant's `last_error` until that reload."),
    e("tenant_unknown", &[r(404, "tenant_unknown")], NO_RPC, "A tenant route (with tenancy on, `/t/{tenant}/...`): the path's tenant segment is not a tenant served here (unknown, disabled, without keys, its files no longer load, are not read within 5 s or changed since the last tenants reload, `default`, or not a tenant name); one fixed body, answered before any credential is read. Also a tenant's keys reload (with tenancy on): the tenant is not one whose keys the server holds (not a tenant, never loaded, disabled, or `default`, whose keys reload is `POST /admin/keys/reload`), or it was removed, disabled, held or given other keys while the keys reload ran, whose keys are then not in force. Also `POST /admin/keys/reload` for a tenant other than the default. Also a tenant's policy reload whose tenant a tenants reload disabled, removed or held with no keys while it ran or waited. Also an admin route (with tenancy on) that the credential's scope does not cover: a default tenant's operator on a platform route (the operators, TLS, tenants and guard reloads, the tenants list and access; the default chain's keys reload and prune are the default tenant's own routes), a platform operator on a tenant's admin routes without a live access (`POST /admin/tenants/{tenant}/access`), or a console sign-in on any admin route; the same status, headers and body as for an unknown tenant, so a caller whose credential is valid but out of scope cannot tell from the answer whether the tenant exists (the response time is not made equal). Also, on the admin path of a tenant served here (other than `default`), a token that is no credential there (unknown, another tenant's operator's, an agent token, an expired platform credential), with the same answer. A request with no token, or with the tenant's own expired operator's token, can tell, as on every other tenant route: a tenant served here answers it `401`. Also `POST /admin/tenants/{tenant}/access` for a tenant not served here, or one that a tenants reload changed, disabled or removed between the access's check and its grant, or when an operators reload moved the credential out of the platform's scope in that time (a `deny` follows its records in both chains). Also a request to a tenant's `POST /t/{tenant}/token` or AuthZEN action search still in flight when a tenants reload disabled or removed the tenant: it is not counted in rate tables of a tenant no longer served. Nothing changed. Also `POST /admin/tenants/{tenant}/retire` for a segment that is not a tenant name, is `default` or `platform`, or names a tenant never served on this store."),
    e("tenants_directory_unreadable", &[r(500, "server_error")], NO_RPC, "A tenants reload (`POST /admin/tenants/reload`, only with tenancy on): `[tenancy] directory` itself cannot be read, or its entries are not listed within 5 s, so no tenant was read and nothing changed. The cause is in the server log."),
    e("tls_certificate_expired", &[r(422, "tls_certificate_expired")], NO_RPC, "A TLS certificate reload: the first certificate of `[server.tls] cert_pem_path` has expired (its `notAfter` is in the past). The certificate in force is unchanged."),
    e("tls_certificate_not_yet_valid", &[r(422, "tls_certificate_not_yet_valid")], NO_RPC, "A TLS certificate reload: the first certificate of `[server.tls] cert_pem_path` is not valid yet (its `notBefore` is in the future). The certificate in force is unchanged."),
    e("tls_file_invalid", &[r(422, "tls_file_invalid")], NO_RPC, "A TLS certificate reload: a `[server.tls]` file can be read but not used (empty, not PEM, no certificate, a private key in the certificate file, no key or more than one private key of any kind, a key or certificate rustls cannot use, dates that cannot be read, a first certificate that is a CA, or a chain of more than 10 certificates or 64 KiB of DER). The message names the setting, never the path or the content. The certificate in force is unchanged."),
    e("tls_file_unreadable", &[r(422, "tls_file_unreadable")], NO_RPC, "A TLS certificate reload: a `[server.tls]` file cannot be read (missing, no permission, not a regular file, too large, not read within 10 seconds), or the key file's owner or mode is refused as at startup. The message names the setting, never the path. The certificate in force is unchanged."),
    e("tls_key_mismatch", &[r(422, "tls_key_mismatch")], NO_RPC, "A TLS certificate reload: the private key of `[server.tls] key_pem_path` does not belong to the first certificate of `cert_pem_path`. The certificate in force is unchanged."),
    e("token_expired", &[r(401, "unauthorized"), r(400, "invalid_grant")], &[j(UNAUTHORIZED, 401), j(UNAUTHORIZED, 200)], "The token verified but has expired (a bearer, or at `POST /token` the subject token or a hop of its chain)."),
    e("too_many_awaited", NONE, &[j(TOO_MANY, 429)], "A request sent with a session id while its agent (128 in its session, 512 over its run), its session (256), its run (1,024), its upstream (8,192) or the proxy (32,768) has as many requests awaiting an answer as it may: retry once some are answered. A batch gets it as an entry for each request refused so."),
    e("too_many_capabilities", &[r(400, "invalid_scope")], NO_RPC, "A request (an exchange, a hop-0 request, `POST /admin/root-token`) asks for more than 1,024 capabilities, more than one token may hold."),
    e("too_many_constraints", &[r(400, "invalid_scope")], NO_RPC, "A request (an exchange, a hop-0 request, `POST /admin/root-token`) has more than 1,024 argument constraints over all its capabilities."),
    e("too_many_one_of_values", &[r(400, "invalid_scope")], NO_RPC, "A request (an exchange, a hop-0 request, `POST /admin/root-token`) has more than 1,024 `one_of` values over all its capabilities."),
    e("too_many_pending_approvals", &[r(429, "too_many_pending_approvals")], NO_RPC, "The run already has the maximum number of pending approvals."),
    e("too_many_sessions", NONE, &[j(TOO_MANY, 429)], "The principal holds `[proxy] max_sessions_per_principal` live sessions at this upstream."),
    e("too_many_streams", NONE, &[j(TOO_MANY, 429)], "The principal has `[proxy] max_streams_per_principal` response streams open, its requests in progress counted too, or asks for a listen stream more than three quarters of them. Nothing was decided or sent."),
    d("tool_not_in_catalog", NONE, DENY, "The tool is not in the catalog and unknown tools are denied."),
    d("tool_not_listed", NONE, DENY, "The upstream never listed the tool and the catalog does not know it."),
    e("ttl_out_of_range", BAD_GRANT, NO_RPC, "The requested lifetime, cut down to `[issuer] max_ttl_seconds`, still gives no representable expiry (`POST /admin/root-token` under a cap past the year 9999; an exchange clamps it to the parent's instead)."),
    e("typ_mismatch", CREDENTIAL, NO_RPC, "The credential's `typ` header does not match its kind, or its payload says it is another kind of token: an `events` member, or, for an ID token, a `token_use` or `typ` claim that names one ([Token types](#token-types))."),
    e("unknown_kid", CREDENTIAL, NO_RPC, "The credential's `kid` is not in its issuer's keys."),
    e("unknown_server", NONE, &[j(UNKNOWN_SERVER, 404)], "No `[[upstreams]]` entry has this name."),
    e("unsupported_alg", CREDENTIAL, NO_RPC, "The credential's signing algorithm is not accepted."),
    e("unsupported_grant_type", &[r(400, "unsupported_grant_type")], NO_RPC, "The `grant_type` is not supported."),
    e("unsupported_media_type", &[r(415, "unsupported_media_type")], NO_RPC, "The console listener requires `Content-Type: application/json`."),
    e("unsupported_token_type", BAD_REQUEST, NO_RPC, "The `subject_token_type` is not supported (neither the JWT URN of an exchange nor a hop-0 credential type)."),
    e("untrusted_issuer", CREDENTIAL, NO_RPC, "The credential's issuer is not an `[[idps]]` entry (for a Workload Authorization Grant, no `[[wag_issuers]]` entry matches its `iss` and tenant claim)."),
    e("upstream_auth_refused", NONE, &[j(UPSTREAM, 502)], "The upstream answered `401`, or `407` as an answer (from the upstream, a reverse proxy in front of it, or a forward proxy before a plain `http://` upstream without a credential): it refused attenuo's own credentials for it, not the agent's token. Its body is not relayed."),
    e("upstream_body_too_large", NONE, &[j(UPSTREAM, 502)], "An upstream body the proxy buffers is over `[proxy] max_upstream_body_bytes`, or has so many JSON values that it would take too much memory ([long answers](config.md#long-answers))."),
    e("upstream_credential_unavailable", NONE, &[j(UPSTREAM, 502), j(UNAVAILABLE, 503)], "The upstream takes the user's own credential ([ADR-0046](../decisions/0046-per-user-upstream-credentials.md)) and it could not be had, so nothing was sent there. HTTP 503: retry after `Retry-After`. HTTP 502: an operator has to act, and the server log says why."),
    e("upstream_invalid_response", NONE, &[j(UPSTREAM, 502)], "The upstream's answer is not one the proxy can filter or label."),
    e("upstream_not_event_stream", NONE, &[j(UPSTREAM, 502)], "The upstream answered a `GET` with something other than an event stream."),
    d("upstream_request_refused", NONE, DENY, "An upstream sent a `sampling/` or `elicitation/` request, or an error answer asking for URL elicitation (`-32042`), that its `[[upstreams]]` entry does not allow. It is recorded and never relayed to the client: the upstream gets this error for a request, and the client gets it in place of the error answer."),
    e("upstream_sign_in_required", NONE, &[j(OPEN_URL, 200), j(UPSTREAM, 200), j(UPSTREAM, 403)], "The upstream is called with the user's own sign-in ([ADR-0046](../decisions/0046-per-user-upstream-credentials.md) section 8), and the user has none that can be used. No setting turns such an upstream on yet. `-32042` goes to a client that said at `initialize` that it opens URLs, with the page in `data.elicitations`; any other client gets `-32005`, with the page's address, when there is one, in `data.url` and in the message. HTTP 403: the client sent no request that can have an answer. Found before the decision, nothing is decided, and there is at most one `deny` record for a delegation chain and an upstream in `[proxy] record_window_seconds`. Once it is written, the later requests in that time name it. Found later, each allowed call gets a second record that names its allow, unless the upstream got the call and refused the sign-in itself."),
    e("upstream_stream_end_shape", NONE, &[j(UPSTREAM, 200)], "The upstream sent an error in the shape of the proxy's stream end; the original is in `data.upstream_error`."),
    e("upstream_timeout", NONE, &[j(UPSTREAM, 504)], "The upstream did not answer in time; it may have acted on the request."),
    e("upstream_unreachable", NONE, &[j(UPSTREAM, 502)], "The upstream could not be reached; nothing was sent."),
    e("upstream_user_not_eligible", NONE, &[j(DENIED, 403)], "The upstream takes the user's own credential ([ADR-0046](../decisions/0046-per-user-upstream-credentials.md)) and the run's user can have none there: another identity provider, or a claim is missing. Nothing is sent there, and the refusal is recorded."),
    e("upstream_user_refused", NONE, &[j(UPSTREAM, 502)], "The upstream takes the user's own credential ([ADR-0046](../decisions/0046-per-user-upstream-credentials.md)) and the broker gives this user none: unknown there, not linked, or blocked. Nothing was sent to the upstream. When every user gets it, the broker does not trust attenuo: its key, `aud` or clock."),
    e("use_dpop_nonce", &[r(401, "use_dpop_nonce")], &[j(UNAUTHORIZED, 401)], "The DPoP proof lacks the current server nonce; retry with `DPoP-Nonce`."),
    e("wag_ceiling_empty", &[r(400, "invalid_target"), r(400, "invalid_scope")], NO_RPC, "A Workload Authorization Grant (`[[wag_issuers]]`, experimental): the request's `resource` (`invalid_target`), or the grant's `scope` claim through `[wag_issuers.scopes]` (`invalid_scope`), leaves nothing of the entry's `capabilities`."),
    e("wag_cnf_unsupported", BAD_GRANT, NO_RPC, "A Workload Authorization Grant (`[[wag_issuers]]`, experimental) has a `cnf` claim: no binding of a WAG is defined, so it is refused rather than read as a bearer WAG."),
    e("wag_dpop_required", BAD_REQUEST, NO_RPC, "A Workload Authorization Grant to a `[[wag_issuers]]` entry with `require_dpop = true` (experimental): the request carries no DPoP proof, so the token could not be bound to a key."),
    e("wag_lifetime_invalid", BAD_GRANT, NO_RPC, "A Workload Authorization Grant (`[[wag_issuers]]`, experimental): its `exp` is not after its `iat`."),
    e("wag_lifetime_too_long", BAD_GRANT, NO_RPC, "A Workload Authorization Grant (`[[wag_issuers]]`, experimental): its `exp` minus `iat` is over the entry's `max_assertion_lifetime_seconds`."),
    e("wag_platform_mismatch", BAD_CLIENT, NO_RPC, "A Workload Authorization Grant from a `[[wag_issuers]]` entry with `client_auth = \"platform\"` (experimental): the client authenticated, but not as the entry's `platform_client` (when every entry is `\"platform\"`: not as any entry's)."),
    e("wag_rate_limited", &[r(429, "rate_limited")], NO_RPC, "A Workload Authorization Grant (`[[wag_issuers]]`, experimental): the entry's `requests_per_minute`, counted across all its workloads, is used up; retry after `Retry-After`."),
    e("wag_scope_invalid", BAD_GRANT, NO_RPC, "A Workload Authorization Grant (`[[wag_issuers]]`, experimental): its `scope` claim is not a string of scopes separated by single spaces (not a string, empty, or with an empty scope)."),
    e("wag_scope_unmapped", &[r(400, "invalid_scope")], NO_RPC, "A Workload Authorization Grant (`[[wag_issuers]]`, experimental): its `scope` claim names a scope that the entry's `[wag_issuers.scopes]` does not map. The grant is refused whole, not narrowed to the scopes that are mapped."),
    e("wag_scope_unsupported", BAD_GRANT, NO_RPC, "A Workload Authorization Grant (`[[wag_issuers]]`, experimental) has a `scope` claim, and the entry has no `[wag_issuers.scopes]` to read it with: map the scopes there, or the platform must issue the grant without one."),
    e("wag_subject_invalid", BAD_GRANT, NO_RPC, "A Workload Authorization Grant (`[[wag_issuers]]`, experimental): its `sub` is empty, longer than 255 bytes with the entry's `subject_prefix`, holds a control or invisible formatting character, or starts or ends with white space."),
    e("wrong_user", &[r(403, "wrong_user")], NO_RPC, "The ID token is another user's."),
];

/// The table entry of `code`, if it has one.
pub fn lookup(code: &str) -> Option<&'static ErrorCode> {
    ERROR_CODES
        .binary_search_by(|e| e.code.cmp(code))
        .ok()
        .map(|i| &ERROR_CODES[i])
}

/// Does the table list `code` as a REST answer with this status and `error`?
pub fn is_rest(code: &str, status: u16, error: &str) -> bool {
    lookup(code).is_some_and(|e| {
        e.rest
            .iter()
            .any(|r| r.status == status && r.error == error)
    })
}

/// Does the table list `code` as a JSON-RPC error with this number?
pub fn is_jsonrpc(code: &str, number: i64) -> bool {
    lookup(code).is_some_and(|e| e.jsonrpc.iter().any(|j| j.number == number))
}

/// Is `code` snake_case ASCII (lower-case letters, digits and single underscores, starting
/// with a letter)?
pub fn is_well_formed(code: &str) -> bool {
    let b = code.as_bytes();
    !b.is_empty()
        && b[0].is_ascii_lowercase()
        && b.last() != Some(&b'_')
        && !code.contains("__")
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sorted and without duplicates (so [`lookup`]'s binary search works and no two entries
    /// collide), every code well formed, and every entry sent in at least one form.
    #[test]
    fn table_is_sorted_unique_and_complete() {
        for w in ERROR_CODES.windows(2) {
            assert!(
                w[0].code < w[1].code,
                "`{}` and `{}`: the table must be sorted by code with no duplicates",
                w[0].code,
                w[1].code
            );
        }
        for e in ERROR_CODES {
            assert!(is_well_formed(e.code), "`{}` is not snake_case", e.code);
            assert!(
                !e.rest.is_empty() || !e.jsonrpc.is_empty(),
                "`{}` is sent in no form",
                e.code
            );
            for r in e.rest {
                assert!((400..600).contains(&r.status), "`{}`: {}", e.code, r.status);
                assert!(is_well_formed(r.error), "`{}`: {}", e.code, r.error);
            }
            assert!(
                !e.meaning.is_empty() && e.meaning.ends_with('.'),
                "`{}`",
                e.code
            );
            for (i, r) in e.rest.iter().enumerate() {
                assert!(!e.rest[..i].contains(r), "`{}` lists {r:?} twice", e.code);
            }
            for (i, j) in e.jsonrpc.iter().enumerate() {
                assert!(
                    !e.jsonrpc[..i].contains(j),
                    "`{}` lists {j:?} twice",
                    e.code
                );
            }
            assert_eq!(lookup(e.code), Some(e));
        }
        assert_eq!(lookup("no_such_code"), None);
    }

    /// A REST `error` that is itself a code names the same condition: it is listed, with that
    /// status, as a form of its own entry, so that `code == error` is valid for an answer with
    /// no `error_description` and no more specific reason.
    #[test]
    fn every_rest_error_member_is_a_code_of_its_own() {
        for e in ERROR_CODES {
            for r in e.rest {
                if r.error == "unauthorized" || r.error == "temporarily_unavailable" {
                    // Always sent with a sub-code in `error_description`.
                    continue;
                }
                assert!(
                    lookup(r.error).is_some(),
                    "`{}`: its `error` `{}` is not a code",
                    e.code,
                    r.error
                );
            }
        }
    }

    #[test]
    fn well_formed() {
        assert!(is_well_formed("lease_revoked"));
        assert!(is_well_formed("a1"));
        assert!(!is_well_formed(""));
        assert!(!is_well_formed("Lease"));
        assert!(!is_well_formed("_x"));
        assert!(!is_well_formed("x_"));
        assert!(!is_well_formed("a__b"));
        assert!(!is_well_formed("id-jag"));
    }
}
