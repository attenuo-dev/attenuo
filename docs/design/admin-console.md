# Admin console: design

Status: implemented (ADR-0008 accepted; see [the admin console guide](../guides/admin-console.md)); this page is the original design. Date: 2026-10-23. Base: `main` at 25649d6.
Related: [ADR-0008](../decisions/0008-admin-console.md) (architecture only), RFC-0001 sections 6 and 7, `docs/design/server.md`, ADR-0006.

Attenuo has a CLI and an `/admin/*` REST surface but no UI. This document proposes an admin console for one job: let an operator read the audit log, see and revoke leases, and test policy, without a terminal. The console is a view over the admin API. It adds no authority that the admin bearer does not already have, and it does not grant anything.

## 1. Goal and non-goals

### Goal

One operator who holds the admin token can answer these questions in a browser:

- What did agents do, for which user, and was it allowed?
- Why was this one call allowed or denied?
- Which leases are alive under this run, and what happens if I revoke this one?
- Is the policy file on disk valid, what is loaded now, and would this call be allowed?
- Is the audit log intact, and how far do the signed checkpoints reach?

The console replaces these CLI views: `attenuo audit tail --follow` (`audit_tail` and `fmt_audit_entry` in `crates/attenuo-cli/src/main.rs`), `attenuo lease show` and `lease revoke`, `attenuo audit verify` (`verify_lines`), `attenuo policy reload` and `policy lint`, `attenuo authzen eval`, and the chain tree of `attenuo token inspect` (`render::render_chain_tree`).

### Screens

**Audit explorer.** A table of audit entries, newest first, one row per entry: seq, time, kind, decision, `server/tool`, the agent path (`agents` joined with `>`), originating subject, reason. Filters: kind (several), decision, reason, subject, agent, server, tool, chain id, lease, time range. "Follow" polls for new entries the way `audit tail --follow` does, using `head` from `GET /admin/audit` (which signs nothing). Each row links to the decision view; each chain id links to a filter on that chain; each lease links to the lease tree. "Export this range" downloads the NDJSON export for offline verification.

**Decision view (one entry).** Everything in the `DecisionRecord` (`crates/attenuo-core/src/decision.rs`) plus context:

- The delegation chain as a vertical list, root first: originating subject, then one row per hop with `agents[i]` and `leases[i]` (the two arrays are built from the same hops in `DecisionRecord::new`, so they pair up), and each lease's current state (active, expired, revoked with time and reason).
- Why: the reason code with a one-line explanation from a fixed table in the UI (`policy_allow`, `policy_deny`, `capability_denied`, `lease_revoked`, `lease_expired`, `lease_unknown`, `chain_not_issued`, `tool_not_in_catalog`, `tool_not_listed`, `invalid_name`, `dpop_required`, `session_mismatch`, and the rest of the `REASON_*` constants), the `policy_ids` that determined it, and for each id the text of that policy in the set loaded now.
- A warning when the policy set has been reloaded since the record was written (an `admin.policies.reload` record with a higher seq exists), because the policy text shown is then the current one, not the one that decided.
- Hash fields (`seq`, `prev_hash`, `entry_hash`, `chain_digest`, `arguments_digest`) and whether a signed checkpoint covers this seq.
- Other entries of the same chain (`chain_id`), so issuance, renewals, calls and revocation of one run read as a timeline.

What this view cannot show, by design of the log: tool arguments (the log stores `arguments_digest` only, RFC-0001 section 7), and the capabilities of each hop (they live in the token, not in the record). The view says so in plain words and offers "paste the token" to decode the chain locally, the same decode `token inspect` does without `--verify`. The pasted token never leaves the page.

**Lease tree.** Entered from a lease id or a chain id. Shows the path from the root lease down to the selected lease, then the subtree under it, one node per lease: agent (from its issuance record), expiry, state, revoke reason. Per lease, a renewal history (the `lease_renew` records whose last lease is this one) and its issuance and revocation records. Revoke opens a confirmation that shows how many leases would change state (the cascade preview), the list of affected agents, and a required reason. After the revoke the result count from the server is shown next to the preview count.

**Policy page.** The loaded set: file path, SHA-256 of the loaded text, policy ids, validation warnings, and the text of each policy (read-only). A "Check file on disk" button that lints the current file against the server's schema and shows issues with line and column, plus whether the file differs from what is loaded. A "Reload" button, enabled only after a clean check, that calls the existing reload endpoint. An "Evaluate this call" form: a chain (paste a token or build one hop by hop from a recent audit record), a server, a tool, and JSON arguments; the answer shows decision, reason, policy ids and the full diagnostics, without touching leases or the audit log.

**Verify and checkpoints panel.** Head seq, the newest stored checkpoints (seq, time, `kid`, signature status), `last_signed_seq` and `unsigned_tail` from verify, `bad_checkpoints` if any, the `kid`s that verify them, and readiness (`/readyz`, including `checkpoint_sink` when configured). "Verify now" runs the full walk on demand only. "Sign head now" is a separate, explicit action because it writes a checkpoint.

### Non-goals

- Granting tokens. Agents get tokens through exchange; the dev root mint (`POST /admin/root-token`) is never called by the console.
- Editing policy files in the browser in v1. The console reads, checks, reloads and evaluates; the file is edited where it lives, under review.
- Multi-tenant RBAC or per-operator identity in v1. There is one static admin bearer today (`[admin] token`); the console uses it and adds no roles. (Since [ADR-0016](../decisions/0016-admin-operators.md): named operator tokens with three fixed roles; the console logs in with `GET /admin/whoami`, shows the operator and role, and disables what the role cannot do. The server enforces the role.)
- Replacing the CLI. Every console action stays possible from the CLI, and scripted use stays on the CLI.
- Charts and metrics dashboards. `/metrics` stays a Prometheus endpoint for existing tooling.

## 2. The existing admin API

Routes are registered in `router()` in `crates/attenuo-server/src/lib.rs`. The admin routes share one `route_layer` running `admin::require_admin` (`crates/attenuo-server/src/routes/admin.rs`): `Authorization: Bearer <[admin] token>` (or `DPoP <token>`, parsed by `routes::bearer_of`), compared in constant time; 403 `admin_disabled` when no token is configured; 401 with `WWW-Authenticate: Bearer realm="attenuo-admin"` otherwise. (Since [ADR-0016](../decisions/0016-admin-operators.md) the bearer may also be a named operator's token, matched by SHA-256 digest against every credential in constant time, and the route's least role from `operators::ROUTE_ROLES` is checked: 403 `admin_role_insufficient` below it.) No route sets CORS headers (the workspace enables `tower-http`'s `cors` feature but no `CorsLayer` is used), and no route sets CSP, `X-Frame-Options` or `X-Content-Type-Options`.

| Endpoint | Method | Auth | Handler | Returns | UI use |
|---|---|---|---|---|---|
| `/admin/audit?from&limit` | GET | admin | `admin::audit_range` | `{entries, next, head}`: entries ascending from `from` (default 1), `limit` 1 to 1000 (default 100), `next` when the page was full, `head` = newest seq. Reading signs nothing. | Usable for the unfiltered "latest" view (compute `from = head - n + 1` as `audit_tail` does). **Gap:** no filters, no newest-first paging, no lookup of one entry. |
| `/admin/audit/verify` | GET | admin | `admin::audit_verify` | `SignedVerifyReport`: `entries`, `ok`, `first_bad_seq`, `checkpoints`, `last_signed_seq`, `unsigned_tail`, `bad_checkpoints`. Walks the whole chain. (Later additions: the prune fields `pruned_through`, `anchors`, `bad_anchors`, and since schema version 10 `span_counts_ok` and `span_count_mismatches`, a lease-store verdict kept apart from `ok`; the Verify page shows it under its own pill.) | Usable as is, on demand only (cost grows with the log). |
| `/admin/audit/checkpoint` | GET | admin | `admin::audit_checkpoint` (`SqliteAudit::checkpoint_signed`) | `{seq, head_hash, at, kid, signature, hash}`. **Signs and stores a new checkpoint** when the head has none. | Not a read: use only behind an explicit "Sign head now" button, never on page load or polling. **Gap:** no read-only list of stored checkpoints. |
| `/admin/audit/export?from&to&kind&chain_id` | GET | admin | `admin::audit_export` | `application/x-ndjson` stream, `Cache-Control: no-store`; filtered exports carry a `filter` header member and do not verify. | Usable as is. The UI fetches with the `Authorization` header and saves a Blob (a plain link cannot carry the header). |
| `/admin/leases/{lease_id}` | GET | admin | `admin::lease_status` | `{lease_id, active, parent, expires_at, revoked_at, revoke_reason}`; 404 for an unknown id. | Usable for one node. **Gap:** no children, no agent, no issue time; the `leases` table (`LEASE_SCHEMA` in `crates/attenuo-audit/src/sqlite/schema.rs`) stores only `id, parent, expires_at, revoked_at, revoke_reason`. |
| `/admin/leases/{lease_id}/revoke` | POST | admin | `admin::revoke_lease` | Body `{reason?}` (`RevokeBody`, `deny_unknown_fields`, empty body allowed). `{lease_id, revoked, reason, audit_id}`; audited as `admin.lease.revoke` / kind `lease_revoke`. | Usable as is for the action. **Gap:** no dry run, so no cascade preview. |
| `/admin/policies/reload` | POST | admin | `admin::reload_policies` | `{policy_ids, warnings, sha256, audit_id}`; 409 `reload_unavailable` without `policy.policies_path`; 422 `policy_invalid` (previous set stays; audited as deny). | Usable as is for the action. **Gap:** no read of the loaded set, no check without swapping. |
| `/admin/root-token` | POST | admin, only with `[dev] allow_root_mint` | `dev_root::mint_root` | A root token. | Never used (granting is a non-goal). Not mounted on the console listener. |
| `/access/v1/evaluation`, `/access/v1/evaluations` | POST | delegation token as bearer (with DPoP proof when bound), or a `[[peps]]` credential plus `[authzen] allow_unsigned_chain` and a chain whose lease bindings match what was issued | `authzen::evaluation`, `authzen::evaluations` | AuthZEN `{decision, context{reason, policy_ids, diagnostics, decision_id}}`. Runs the full `Pipeline::decide`: lease check, policy, **and an audit `decision` record per evaluation**. Diagnostics only for PEPs by default. | Not usable for the tester as is: the admin holds no delegation token, an admin-built chain fails `chain_not_issued`, a test would fail on expired leases, and every test would write a `decision` record indistinguishable from a real call. **Gap:** an admin dry-run evaluation. |
| `/readyz` | GET | none | `ops::readyz` | `{ready, checks{audit, leases, checkpoint_sink?}, degraded?}`, 503 when not ready; error text only in the server log (SR-38). | Usable as is for a status line. |
| `/healthz` | GET | none | `wellknown::healthz` | Liveness. | Not needed. |
| `/.well-known/jwks.json` | GET | none | `wellknown::jwks` | Issuer public keys, including `previous_key_paths`. | Usable as is: list `kid`s that verify checkpoints. The keys of `previous_audit_key_paths` are not in it. |
| `/.well-known/authzen-configuration` | GET | none | `wellknown::authzen_configuration` | AuthZEN metadata. | Not needed. |
| `/metrics` | GET | none, on the separate `[metrics] listen` listener only | `metrics::router` | Prometheus text. | Not used (other port, other origin). Its exposure rule is the precedent for the console listener (below). |
| `/token`, `/token/renew`, `/mcp/{server}` | POST, GET, DELETE | agent credentials or delegation tokens | `token::exchange`, `renew::renew`, `attenuo_proxy::router` | Not admin routes. | Never called by the console. |

### Gaps, as proposed API changes

All new routes sit behind `require_admin`. All are read-only except where stated. None changes the hashed record format.

- **G1. Filtered, two-way audit paging.** Extend `GET /admin/audit` with optional `kind` (comma-separated), `decision`, `reason`, `subject`, `agent`, `lease`, `server`, `tool`, `chain_id`, `since`, `until` (RFC 3339), `order=asc|desc` (default `asc`, so existing callers see no change), and `before` (a seq, for descending pages). The response keeps `{entries, next, head}` and adds `prev`. Implementation: widen `attenuo_audit::RecordFilter` (`crates/attenuo-audit/src/export.rs`) and `SqliteAudit::range_filtered`; `decision`, `reason`, `originating_subject`, `server`, `tool`, `at`, `kind`, `chain_id` are columns already (the last four indexed). `agent` and `lease` match the JSON text with an escaped `LIKE` prefilter and an exact check on the decoded record, the same technique as `SqliteAudit::by_lease`. Because those two scan, the handler caps the seq window it scans per page (for example 50 000 rows) and returns `next` or `prev` so the client keeps paging. The renewal history of a lease is `kind=lease_renew&lease=<id>&chain_id=<root>` with a client-side check that the lease is the last one in `leases`.

  Later superseded for paging: `before`, `next` and `prev` were replaced by one opaque `cursor` / `next_cursor` style shared by every admin list route, and `from` / `to` became a `seq` range filter (audit finding K-7; see [Paging](../reference/http-api.md#paging)). The tables in this note describe the API as it was when the console was designed.
- **G2. One entry.** `GET /admin/audit/entries/{seq}` and `GET /admin/audit/records/{id}` (the record UUID that proxy denials and AuthZEN answers return as `decision_id`). The second needs an index; an expression index `ON audit(json_extract(record_json, '$.id'))` created with `IF NOT EXISTS` at open is enough and does not touch hashed data. The response is `{entry, lease_states, covered_by_checkpoint, policy_reloaded_after}` so the decision view needs one request.
- **G3. Stored checkpoints, read-only.** `GET /admin/audit/checkpoints?before&limit` from the `checkpoints` table (newest first; `SqliteAudit::checkpoints_between` and `last_checkpoint` exist). Never signs.
- **G4. Lease tree with cascade preview.** `GET /admin/leases/{lease_id}/tree?max_nodes=` returns `{root, ancestors[], nodes[], would_revoke, truncated}`. `nodes` is the subtree, each `{lease_id, parent, expires_at, revoked_at, revoke_reason, active, agent, issued_at, issued_seq}`. It uses the same recursive CTE over `leases_parent_idx` as `revoke_in`, read-only, capped (default 1000 nodes). `would_revoke` counts unrevoked nodes in the subtree, which is exactly what `revoke_in` would change at that moment. Agent and issue time come from the issuance records (`kind` in `root_token`, `exchange`) of the chain, found through the indexed `chain_id` (the root lease, reached by walking `parent`). This is the "dry-run revoke" as a GET, so the preview needs no CSRF-sensitive request. It needs a new `SqliteLeaseStore::subtree` (and `MemoryLeaseStore` parity for tests); it does not need a `LeaseStore` trait change.
- **G5. Policy read and check.** `GET /admin/policies` returns `{path, sha256, loaded_at, policy_ids, warnings, policies: [{id, text}]}`. The engine does not keep the loaded digest or time today (`reload_policies` computes the digest and drops it), so `AppState` gains a small "loaded policy info" field set at startup and on reload. `GET /admin/policies/check` reads `policies_path`, runs `attenuo_policy::lint::lint` against `PolicyEngine::schema_text()`, and returns the `LintReport` plus `{sha256, differs_from_loaded}`. It swaps nothing and writes no record.
- **G6. Dry-run evaluation.** `POST /admin/policies/evaluate` with an AuthZEN `EvaluationRequest` whose `subject.properties.chain` is required, or `{token}` instead of a chain. A token is signature-checked with the server's `Verifier`; an expired token is accepted with a flag, since the question is "what would policy say". A bare chain is checked with `validate_at` only. The handler calls `PolicyEngine::authorize` (the capability stage and Cedar, as `Pipeline::decide_inner` does after the lease check), and returns `{decision, reason, policy_ids, diagnostics, lease_check: "skipped", chain_source: "token" | "admin_supplied"}`. No lease check, no audit record, no metrics decision counter. A later option `against=file` would evaluate against the on-disk file before reload.
- **G7. Response hardening on admin routes.** Every `/admin/*` JSON response gets `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Today only the export and token responses set `no-store`.

## 3. Architecture

### Options

**(a) Static files embedded in `attenuo-server`, vanilla HTML, JS and CSS, no build step.** A `ui/` directory in the server crate holds `index.html`, `app.js`, `app.css` (and perhaps one JS file per screen). They are compiled in with `include_bytes!` into a fixed table of `(path, content type, bytes)`, served under `/admin/ui/`. A hand-written table of five or so entries needs no new crate; `rust-embed` (proc macro, plus `mime_guess` and a walkdir dependency, and a debug mode that reads from disk) or `include_dir` would save a few lines and add a dependency to audit in `deny.toml`. The ETag is the SHA-256 of the bytes, computed at startup with `sha2` (already a dependency).

**(b) A TypeScript app under `ui/`, built in CI and embedded.** Same serving, but the source is TypeScript with a bundler and probably a component library. CI already runs Node for the TypeScript SDK (`.github/workflows/sdk-typescript.yml`), so the toolchain is not new. But `cargo build` and `cargo install` from source would then depend on either a Node build or a committed `dist/`, the npm tree adds hundreds of transitive packages to the supply chain of a security product, and every UI change becomes a two-toolchain change.

**(c) A separate process.** A standalone console (any stack) that calls the admin API over HTTP. It needs its own deployment and config, it holds the admin token in a second process, and it is cross-origin to the API, so the server needs CORS for `/admin/*` (which it has never had). It would make sense only if the console had to serve several attenuo servers, which is out of scope.

### Weighing

| | (a) embedded vanilla | (b) TS, embedded | (c) separate process |
|---|---|---|---|
| Dependency surface | None new (with `include_bytes!`) | npm tree at build time | New deployable, its own deps |
| CI | One Rust test that scans the assets; curl smoke | Node build before cargo; lint, type check | Separate pipeline |
| CSP | Strict: `script-src 'self'`, no inline, no `eval` | Strict is possible; bundlers sometimes need care with inline chunks | Its own policy, plus CORS on the API |
| Same origin as API | Yes | Yes | No: needs CORS and preflights |
| One maintainer can explain it | Yes, files are read as written | Needs the bundler and framework in their head | Two services to run |
| Cost when the UI grows | JS gets long; no types | Scales better | Scales, at operational cost |

### Where it is served: a dedicated console listener

Serving `/admin/ui/` on the main listener puts the console on the same origin as `/mcp/{server}`. The proxy forwards the upstream `Content-Type` for responses it does not filter (`FORWARD_RESPONSE_HEADERS` in `crates/attenuo-proxy/src/proxy.rs`), so a hostile upstream that answers with `text/html` would run script in the console's origin, if a browser could be made to load it. Today that needs a delegation token in a header, which makes it hard, but the console should not depend on that.

So the recommendation follows the `/metrics` precedent (`MetricsSection` and `check_listen` in `crates/attenuo-server/src/config.rs`, SR-38): a separate, opt-in listener.

```toml
[admin_ui]
enabled = false            # default: no console
listen = "127.0.0.1:9101"  # loopback by default
allow_public = false       # refuse to start off loopback unless set, and warn when set
allow_write = false        # mount revoke and reload on this listener only when true
```

That listener serves the embedded assets under `/admin/ui/` (with `/` redirecting there) and mounts the same admin handlers under `/admin/*` with the same `require_admin` layer. The console and its API are then same-origin, so no CORS is needed and none is added; the console is a different origin from the proxy and from `/token`. The main listener keeps `/admin/*` for the CLI, unchanged. With `allow_write = false` the console listener mounts only read routes, so "read-only by default" is enforced by the server, not only by the page. `POST /admin/policies/evaluate` counts as a read for this purpose (no side effects).

### How the browser holds the admin token

Two candidates:

1. **Header-only, token in page memory.** A login screen takes the token, checks it with `GET /admin/audit?limit=1`, and keeps it in a JS variable in a closure. Every request sends `Authorization: Bearer`. Nothing is written to `localStorage`, `sessionStorage`, cookies or URLs. Reloading the page or opening a new tab asks again. The page forgets the token after an idle timeout (15 minutes) and on "Lock".
2. **Session cookie minted from the admin token.** `POST /admin/session` with the bearer returns a random session id in a `__Host-` cookie with `HttpOnly; Secure; SameSite=Strict; Path=/`, stored server-side with an expiry, plus a CSRF token that writes must echo in a header, and an `Origin` check.

**Recommendation for v1: header-only, in memory.** Reasons:

- It adds no authentication mechanism to the server. `require_admin` stays the one check, which matters while admin auth is still the v0 static bearer.
- Browsers do not attach `Authorization` headers on their own, so there is no ambient credential and CSRF does not arise. A cookie brings CSRF back and needs SameSite, a CSRF token and an Origin check to remove it again.
- No session store, no session expiry logic, no logout endpoint, no cookie `Secure` handling on a plain-HTTP loopback listener (where `__Host-` cookies do not work).

The cost, stated plainly: a script injected into the console could read the static token and send it out, while with an `HttpOnly` cookie it could only act during the session. The mitigations are the strict CSP below (no inline script, `connect-src 'self'`, Trusted Types), rendering by `textContent` only, a short idle timeout, and the fact that the token is already rotatable through `ATTENUO_ADMIN_TOKEN`. When operators log in through an identity provider (OIDC or similar; ADR-0016 added named operator tokens with roles, but no login), the console should switch to a short-lived server session in a `__Host-`, `HttpOnly`, `SameSite=Strict` cookie with CSRF token and Origin check. Only the console's single `api()` fetch wrapper changes.

### Cookie mode: console sign-in (experimental)

[ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md) section 9 adds the session the paragraph above asks for once operators log in through an identity provider: `[admin_ui.oidc]`. It is built in three parts (PR 14 of the [multi-tenancy plan](multi-tenancy-plan.md)): the server half, the page's half, and the sessions in the database. With the third part the section is accepted at start, as experimental: the server logs a warning, and it has been tried against test providers, Keycloak and authentik, and no commercial one.

How it works:

- `GET /admin/ui/login` sends the browser to the provider (authorization code, PKCE `S256`, fresh `state` and `nonce`) and sets `__Host-attenuo-login` (`HttpOnly; Secure; SameSite=Lax; Path=/`), which binds the browser to that sign-in. `GET /admin/ui/callback` checks the state against the cookie, redeems the code, checks the ID token, maps its claims to a role and sets `__Host-attenuo-session` (`HttpOnly; Secure; SameSite=Strict; Path=/`), which is the session's id, its latest end, a tag of its account and a mark for the line of the look-ups (not used yet), signed under the key of the login cookie. The server keeps only the SHA-256 of the session id ([what is stored](#what-the-database-holds)).
- The server keeps the provider's discovery document for 300 seconds. When a sign-in needs a new one, one fetch runs at a time, in a task of its own, and all who need it wait for its end (at most 10 seconds). A failed fetch stands for 5 seconds. So how often the provider is asked for the document does not depend on how many sign-ins start, also while it does not answer (`OidcClient::discovery`).
- The cookie works on the console listener only. The main and admin listeners never read cookies, and the proxy forwards no `Cookie` header to an upstream.
- `SameSite=Strict` does not stop the main listener on the same host, which serves upstream content: cookies ignore the port, so it is the same site. So every request with the cookie that is not a `GET` needs `Origin` equal to the console's origin, `Content-Type: application/json`, and the session's CSRF token in `X-Attenuo-CSRF`; every other request with the cookie needs the CSRF header too, but `GET /admin/whoami`, which answers the token. The custom header makes a browser send a preflight, which the console never answers with CORS headers, so a script on another origin cannot send it. A script injected into the console itself can still act during the session, but it cannot read the cookie.
- The token form stays (`allow_token_login = true`, the default) as break-glass when the provider is down; each use is logged as a warning and counted.

**The page's half (as built).**

- **How the page knows.** Before it holds any credential, the page must know whether sign-in is on and whether the token form is allowed. With `[admin_ui.oidc]` the server adds one element to `index.html` when it serves it: `<meta name="attenuo-console-sign-in" content="token-login-allowed">`, or `content="token-login-off"` when `allow_token_login = false`. Both values are fixed text; nothing from the provider, the section's strings or a request goes into the page. It tells nothing new: `GET /admin/ui/login` already shows whether sign-in is on (a redirect or 404), and any bearer on a console without token login already gets 403 `console_token_login_disabled`. A `<meta>` element, not an inline script, so the CSP stays as it is. Without the section every file, the page included, is served byte for byte as compiled in (a test pins this), and the page behaves as before.
- **Signed out.** The page shows "Sign in", which navigates to `/admin/ui/login`. Under it, only while token login is allowed, the token form as "Break-glass"; with `allow_token_login = false` the form is not in the page at all.
- **Signed in.** At load the page calls `GET /admin/whoami` with the cookie and no CSRF header. A session answers the display name, the role and the CSRF token. The header shows `<display name> · <role>` as text (a name holding markup stays text; a test signs in with one), and the Lock button becomes "Sign out". The CSRF token is kept in a variable of `api.js` only, never in Web Storage or a cookie; the session cookie is `HttpOnly`, so no script can read it. A reload signs in again from the cookie.
- **`api()` in cookie mode** sends `X-Attenuo-CSRF` and no `Authorization`, `credentials: 'same-origin'`, and `Content-Type: application/json` on writes; the browser adds `Origin`. In token mode it sends the bearer and `credentials: 'omit'`, as before, so a token request never carries the cookie.
- **A 401** (`console_session_invalid`, or any other) forgets the CSRF token and returns the page to the signed-out state with "Your console session has ended. Sign in again."
- **Sign out** posts to `/admin/ui/logout` (`Origin`, the CSRF header, JSON) and then follows `end_session_url` when there is one and it is an `http` or `https` URL; otherwise the page shows the sign-in screen. After 15 minutes without input the page ends the session the same way, but does not follow the provider's sign-out page.
- **The browser test.** `tests/console/signin.test.cjs` runs against two real `attenuo-server` processes started from their config files with `[admin_ui.oidc]`, each with a fake identity provider (`crates/attenuo-server/examples/console_sso.rs`). The test signs in, checks the header, the cookie flags and that Web Storage is empty, reloads the operators (the write carries the CSRF header and no bearer), then shows from a page on another port of the same host that it cannot write: a `fetch` with the CSRF header is stopped by the preflight, it cannot read `GET /admin/whoami`, and a form post, which the browser sends with the cookie, is refused 403 `console_origin_mismatch`. Then a session the server ended goes back to "Sign in", "Sign out" passes through the provider's sign-out page and back, the token form works as break-glass, and a server with `allow_token_login = false` shows no token form.

**Step-up and revocation (as built, plan PR 15).**

- **The list** of actions that need a recent sign-in is one table, `console_oidc::STEP_UP_ROUTES` ([HTTP API](../reference/http-api.md#step-up)). `console_auth` checks it after the role, for session requests only: a bearer, on the console or anywhere else, never meets it. A second table, `STEP_UP_EXEMPT`, names each route that is not a plain read, or needs more than `viewer`, and is not on the list, with the reason. A test reads the routes mounted in the console router's source (it follows the routers merged there that are built in the files it reads, and fails on a mount it cannot read, a path that is not a literal, or a merge of a router built elsewhere, the MCP proxy's excepted) and `ROUTE_ROLES`, and fails on any route on neither table. Behind the test, `is_step_up_route` fails closed: a method other than `GET` or `HEAD` on a route on neither table needs a recent sign-in, so a route the scan misses is a step-up route, not an exempt one.
- **An approval grant** is on neither the list nor a plain exemption: `POST /admin/approvals/{id}` is exempt at the gate because a decline needs no recent sign-in and the gate runs before the body is read. The handler calls `require_recent_for` once it reads `decision: grant`, which is `require_recent`, the gate's own check, with the same answer, so the page's step-up and retry work for it unchanged.
- **The answer** is `401 step_up_required` with a `step_up` member (`start`, `method`, `max_age_seconds`, `acr`, `reason`). It is not a logout: `api()` reads the code before it treats a 401 as an ended session.
- **The page** then posts to `/admin/ui/step-up` (a fixed path; it never follows a URL from the error), keeps the action it was doing (method, path and JSON body, never a credential) in `sessionStorage` under one key, and navigates to the provider. The callback sends the browser to `/admin/ui/?step_up=done`. At load the page always takes the kept action out of `sessionStorage`, and only with `step_up=done` sends it again, once, with `stepUp: false`, so a second `step_up_required` is shown and not followed. A kept action older than 10 minutes, or that is not a `POST` to an admin route, is dropped. The page then shows the view the action came from and the outcome in the status line.
- **Binding.** The login cookie of a step-up holds the SHA-256 of the session id in its sealed part (below). The session cookie is `SameSite=Strict` and so is not sent on the provider's redirect to the callback; the binding comes from the sealed cookie instead, so it cannot be changed in the browser, and the store raises the session only when the new ID token has its issuer and `sub` (one transaction). No schema change: `console_sessions` already had `auth_time` and `acr`.
- **The role at a step-up** comes from the new ID token's claims and the mappings in force, not from the claims kept at the first sign-in: no role deletes the session (`console_step_up_no_role`), otherwise the session keeps the new claims and role, written in the transaction that raises `auth_time`.
- **Revocation and sign-ins in progress.** A sign-in in progress does not name its account, so a revocation cancels all of them: it raises the cancel counter (`console_scim_state.cancel_counter`) in the transaction that deletes the account's sessions. The login cookie holds the counter of its start, and the transaction that makes the session, or writes the step-up, compares the two. So a callback held back from before the revocation either made its session first, and the revocation deletes it, or finds the counter moved and makes none (`console_login_state_invalid`). On Postgres both take one advisory lock. Every operator's sign-in in progress has to start again after a revocation, so one caller may revoke at most 6 times a minute (429 `rate_limited`). A change of the join settings raises the counter too.
- **Audit order.** The session store and the audit log are separate stores, so a sign-in or step-up writes the session first and its record after, and takes the write back when the record fails: a new session is deleted before its cookie is sent; a step-up is undone with `console_undo_step_up`, a compare-and-set that puts back the old `auth_time`, `acr`, claims and role only while the session still holds what the step-up wrote, and an undo that finds something else there, or fails, ends the session. A store error whose commit may have happened (Postgres) is followed by a read of the session, and the record says what is true; a session that does not hold the step-up ends, since the write may still show later. A callback, from the place it gets on, and what a logout or a revocation writes and records are each one task (`to_the_end`), which goes on when the client goes away.
- **The browser test** tells the fake provider to make its sign-ins an hour old (`POST /control/auth-age`, a control of the fake provider only), signs in, presses the operators reload, and checks the trip to the provider (`prompt=login`, `max_age=0`), the retry, the record and that `sessionStorage` is empty again.

#### What the database holds

Sessions and the marks of used sign-ins are rows of two platform tables, `console_sessions` (schema 12) and `console_used_sign_ins` (schema 29), in whichever store the server runs on: SQLite, Postgres or memory. The rule is that nothing in the database lets someone who reads it act as an operator or finish a sign-in.

- **A sign-in in progress** is not in the database ([ADR-0050](../decisions/0050-console-sign-in-without-a-stored-start.md)). `__Host-attenuo-login` holds it: `v1.` and, in base64url, 32 random bytes, a sealed part and its tag, 165 characters in all. The sealed part has the time of the start, the cancel counter and the change counter of that moment, and for a step-up the digest of its session, a keyed tag of its account and whether all roles of the account came from tenants. It is sealed with AES-256-GCM. The key of each cookie, its nonce, the `state`, the nonce of the ID token and the PKCE verifier are all worked out (HMAC-SHA256, each under a label of its own) from the random bytes and a key of the server; the additional data names the format, the issuer, the client id and the redirect URI. The server's key comes from the issuer's signing key, as the key of the DPoP nonces does, so nodes with the same signing key open each other's cookies; it is made at the start, so a keys reload does not change it. The server seals only under random bytes it has just made, and never seals a cookie again. A browser can read none of it but the random bytes, and can change none of it.
- **A session** is keyed by the SHA-256 of the session id (32 bytes of the cookie) and holds the SHA-256 of its CSRF token, the issuer, `sub`, the display name, the claims the role mappings read, the role at sign-in, the `client_id` it was signed in with, and its times. A digest cannot be sent as a cookie or a CSRF header.
- **Accounts and groups** of operators have four platform tables of their own (`console_accounts`, `console_groups`, `console_group_members`, `console_scim_state`), for the SCIM endpoint of [ADR-0045](../decisions/0045-saml-and-scim-for-console-operators.md). They hold user names, group names and the provider's ids, and no secret. They are filled only with `[admin_ui.scim]`, and the code that works out a role does not read them.
- **A known browser** is not in the database either. A finished sign-in sets `__Host-attenuo-browser` (`HttpOnly; Secure; SameSite=Lax; Path=/`, 30 days), sealed as the login cookie is, under a key and labels of its own, 101 characters. It holds a keyed tag of the account (issuer and subject), the day, and whether all roles of the account came from tenants. It opens nothing: only the callback reads it, to choose the places it waits for (below). The logout leaves it.
- **A used sign-in** leaves the SHA-256 of its `state`, for 20 minutes from its start.
- **A test** (`the_database_holds_no_secret_of_a_sign_in`) scans every file of the SQLite database after a sign-in and with a sign-in in progress: the session cookie, the session id's bytes, the CSRF token, the login cookie, the `state`, the nonce and the verifier are in none of them.

#### The rules each write keeps

- **One use of a sign-in.** The transaction that makes the session, or writes the step-up, inserts the mark of the sign-in, whose key is the SHA-256 of its `state`. So of two callbacks with one `state` only one makes a session, on every node and also with a provider that takes a code twice (a conformance case runs them in parallel on every store). Beside that, one process completes a sign-in once at a time. A callback that fails before the transaction leaves no mark. The mark stays for 20 minutes from the start of the sign-in, longer than its cookie can be opened (10 minutes, and 60 seconds for two clocks that differ).
- **Bounds in the same transaction.** A new session first deletes the ended ones, then makes room under the bounds, then inserts, in one write transaction (SQLite `BEGIN IMMEDIATE`; Postgres takes an advisory lock first, so two writers cannot both see room): at most 8 per account (the least recently used one ends) and 4096 in all (past that the sign-in is refused, 503 `console_sessions_full`, and nothing is written).
- **Starts and places.** A start writes nothing and is not bounded: its cost is one sealing. It reads the two counters at most once a second for all starts, and again after a change by this server. A callback first opens the cookie and compares the `state`, which costs no call, and then takes a place to ask the provider from. There are 32 places, and at most `sign_in_calls_per_second` calls start in a second (3 when it is not set), after a burst of 32 (the open places; the next point has the kept ones). The callbacks that wait (at most 256, for at most 10 seconds) get the places in turns by client address: an IPv4 address or an IPv6 /64 of the TCP peer the listener accepted, never of a header. In a full room the newest of the address with the most gives way. A 429 or a 5xx of the token endpoint holds the places back for its `Retry-After` (1 to 60 seconds). Without a place the answer is 503 `console_sign_ins_full` with `Retry-After`, and the cookie stays. The limits: someone can make login cookies by starting sign-ins and send callbacks with codes that they made up. Each takes a place until the provider refused the code. Such an address gets one turn in each round, so another address waits for one round at most; at 3 calls a second a round of about 30 addresses takes the whole 10 seconds, and then a browser that never signed in here is refused; browsers behind one proxy share the turn of its address. Sessions are not affected.
- **Kept places.** 16 more places are for known browsers (the cookie above, up to 30 days old) and for step-ups, whose login cookie names the account of their session. They have a rate of their own, 1 call a second after a burst of 16, and a room of 64 of their own, with turns by account, so callbacks at the open places take nothing from them. So the provider has at most 48 calls of callbacks at once. A known browser is not a harmless one, so there are bounds: one account has at most 2 of the 16 at a time. Accounts whose roles all come from tenants have at most 8 together, take turns with the others as one group, and give way first in a full room while they hold more than half of it. When the provider refused three codes in a row that came with one account, its browsers and step-ups use the open places for 10 minutes (one that waits already is refused with 503 at once, takes no place and nothing of the rate, and comes back), and the log has one warning with the account's tag, which the line of each finished sign-in has too. An answer that pauses the open places does not pause these. These counts are in the memory of the leader and start again with it. The limits: a first sign-in from a new browser uses the open places. A person who may not sign in any more still has the use of 2 kept places for up to 30 days, and no way in.
- **Time.** A session ends at its absolute end, after its idle time, or when its last use is more than 60 seconds after the server's clock: a clock set back cannot keep a session alive past its idle time by making it look new. A login cookie from more than 60 seconds in the future is refused for the same reason. The last use is written at most once a minute.
- **Roles.** The role is worked out again on each request from the kept claims and the mappings in force, which `POST /admin/operators/reload` can change. A session whose claims map to no role, or that was made with another `issuer` or `client_id` than the configured one, is deleted on that request.
- **Postgres.** Every call is a fenced write, or a fenced read when it has nothing to write (the two counters, the count of live sessions, the first look-up under another tenant's prefix, and the look-up of a session whose last use was written within the minute or of an id that no session has): only the leader reads or changes sign-in state, and `GET /admin/ui/login`, the callback and the logout are leader-only routes. A look-up that writes the last use locks its row, so a logout that races it ends the session either way.
- **Fixation.** The session id is 32 random bytes chosen at each callback; a cookie the browser already had is never adopted (`a_planted_session_cookie_is_never_adopted`).
- **The maintenance timer** deletes ended rows, at most `[leases] maintenance_batch_rows` of each table per run. The calls refuse an ended row anyway; this only frees the space.

### CORS

None. The console listener serves the page and the API from one origin. The server sends no `Access-Control-Allow-Origin` on any admin route, and a test asserts that (a cross-origin `Origin` header gets no CORS headers back). The `cors` feature of `tower-http` can stay unused.

### Headers on the console listener

Every response:

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
```

API responses also carry `Cache-Control: no-store`. Static assets carry `Cache-Control: no-cache` with an ETag, so a server upgrade never serves a stale script.

### Recommendation and upgrade path

Choose (a), served on the opt-in `[admin_ui]` listener, header-only token in memory. It adds no dependency, keeps one toolchain, allows the strictest CSP, and every file can be read and reviewed as shipped.

Upgrade path: the console talks only to documented JSON endpoints, so the API is the contract. If the vanilla code outgrows one maintainer (rough signal: more than about 2 000 lines of JS, or a need for shared components and types), move to (b) with the same listener, the same paths, the same headers and the same embed mechanism; a superseding ADR records it. Moving to (c) stays possible because nothing in the API assumes the console is embedded.

## 4. Security

### Threat model deltas

The console adds a browser to the admin trust boundary. Before it, the admin token lived in a shell and the audit content was printed as text.

| Threat | Where it comes from | Mitigations (mechanism) |
|---|---|---|
| **XSS from audit content.** Stored strings reach the page. | Caller-controlled strings are stored verbatim: `tool` and `server` (a name that fails `ToolCall::check_names` is still recorded with reason `invalid_name`, and AuthZEN `action.name` becomes `tool`), `session_id` (client header), `originating_subject` (IdP `sub`), `revoke_reason` (admin text), policy ids and policy text, lint messages, error `detail`. Tool arguments are not stored (only `arguments_digest`), which removes the largest vector but not the others. | (1) The page builds DOM with `createElement` and `textContent` only; no `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, inline handlers or `javascript:` URLs. (2) CSP `script-src 'self'` with no `'unsafe-inline'` and `require-trusted-types-for 'script'` makes the browser refuse those sinks. (3) A Rust unit test scans the embedded JS for the forbidden sinks and fails the build. (4) API responses are `application/json` with `nosniff`, so opening one directly never renders HTML. (5) Long values are truncated for display with the full value in a copyable field. |
| **CSRF on revoke and reload.** | A page on another origin makes the operator's browser send a write. | (1) Header-only auth: there is no ambient credential, so a cross-site form, image or `fetch` without the token gets 401. (2) No CORS, so a cross-site script cannot read responses or send a preflighted `Authorization` header. (3) On the console listener, admin `POST`s require `Content-Type: application/json`, which a cross-site form cannot send. (4) If a cookie session is ever added, it must come with `SameSite=Strict`, an `Origin` check and a CSRF header token; the ADR records this as a condition. |
| **Clickjacking a revoke.** | The console framed by another page. | `frame-ancestors 'none'` and `X-Frame-Options: DENY`. |
| **Token theft from the browser.** | Storage, history, logs, referrers, extensions. | Token held in a closure variable only; never in `localStorage`, `sessionStorage`, cookies, URLs or query strings (the export download uses `fetch` plus a Blob, not a link with a token). `Referrer-Policy: no-referrer`. `connect-src 'self'` and `img-src 'self'` block the simple ways to send it elsewhere. The login field is `type=password autocomplete=off`. Idle timeout of 15 minutes and a "Lock" button clear it. The server never echoes the token. |
| **Disclosure of audit records to non-admins.** | A console listener reachable from a network; a shared browser's cache. | Console off by default; loopback by default; start refused off loopback without `allow_public` (same rule as `[metrics]`, SR-38), with a startup warning when set. Every data route keeps `require_admin`; only the static assets are public, and they contain no data. `Cache-Control: no-store` on API responses. |
| **Accidental or hurried destructive action.** | A misclick, the wrong lease id. | Server side: `allow_write = false` by default, so revoke and reload are not mounted on the console listener. Page side: the page opens read-only; writes need "Enable changes" for the session; revoke shows the cascade preview (`would_revoke`, affected agents), requires a reason, and requires typing the last 6 characters of the lease id; reload is enabled only after a clean check of the same file digest. Every write is already audited (`audit_admin`). |
| **Admin-supplied chains in the evaluate tester.** | An admin evaluates a chain nobody issued. | `POST /admin/policies/evaluate` writes no audit record and touches no lease, so a made-up chain cannot leave records in a user's name (the concern behind SR-08 and `chain_not_issued`). Its answer is labelled `chain_source: admin_supplied` and `lease_check: skipped`. |
| **Load from expensive reads.** | Full verify walks; `LIKE` scans for agent and lease filters. | Verify runs only on click, with one verify in flight at a time (a server-side guard returns 429 to a second). Filtered queries cap the scanned window per page. Page size stays capped at `MAX_AUDIT_PAGE` (1000). |
| **Guessing the admin token.** | The console listener is one more place to try it. | Unchanged rules: 32-byte minimum and placeholder refusal off loopback (`check_admin_token`), constant-time compare. Not new, but noted: there is no rate limit on failed admin auth on either listener. |

### What does not change

The console adds no authority. Every action it takes is an existing admin action or a read. It holds no state on the server. The dev root mint is never mounted on the console listener, whatever `[dev] allow_root_mint` says.

## 5. v1 scope, in PR-sized steps

Server-side API first, so each step is useful from the CLI and `curl` before any page exists. Each PR keeps `cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace`, `cargo deny` green.

### PR 1: Audit query API (G1, G2, G3, G7)

Changes: filters and descending paging on `GET /admin/audit`; `GET /admin/audit/entries/{seq}`; `GET /admin/audit/records/{id}` with the expression index; `GET /admin/audit/checkpoints`; `no-store` and `nosniff` on admin JSON.

Acceptance:
- Existing calls without new parameters return byte-identical JSON shape (`entries`, `next`, `head`) in ascending order.
- Each filter returns exactly the matching entries; `agent=l1` does not match `l10`; `%` and `_` in a value match literally.
- `order=desc&before=N` pages back to seq 1 with no gaps or repeats.
- `GET /admin/audit/checkpoints` leaves the `checkpoints` row count unchanged.
- Unknown `kind` is 400; missing bearer 401; no admin token configured 403.

Tests: new `crates/attenuo-server/tests/admin_api.rs` (filters, paging both ways, lookup by seq and by id, 404s, auth); unit tests in `crates/attenuo-audit/src/sqlite.rs` (now `sqlite/tests.rs`) for the widened `range_filtered` and the index migration on an existing database.

### PR 2: Lease tree and cascade preview (G4)

Changes: `SqliteLeaseStore::subtree` (and `MemoryLeaseStore` parity); `GET /admin/leases/{lease_id}/tree`.

Acceptance:
- For a root, child and grandchild, the tree of the child lists the root as ancestor and the grandchild as node, with agents from the issuance records.
- `would_revoke` equals the `revoked` count that `POST .../revoke` returns right after, for fresh, partly revoked and fully revoked subtrees.
- The endpoint never changes a row (`revoked_at` unchanged before and after).
- `max_nodes` caps the answer and sets `truncated`.

Tests: in `admin_api.rs`, built through real exchanges as in `tests/e2e.rs`; a store unit test with a parent cycle to show the CTE terminates.

### PR 3: Policy read, check and dry-run evaluate (G5, G6)

Changes: loaded-policy info in `AppState`, set at startup and on reload; `GET /admin/policies`; `GET /admin/policies/check`; `POST /admin/policies/evaluate`.

Acceptance:
- After a reload, `GET /admin/policies` shows the new `sha256` and ids; after a failed reload it still shows the old ones.
- `check` on a broken file returns issues with line and column and leaves the loaded set in force.
- For a chain from a real token with active leases, `evaluate` returns the same decision, reason and policy ids as `POST /access/v1/evaluation` with that token.
- `evaluate` leaves the audit head unchanged and works with a revoked lease (`lease_check: skipped`).
- A token with a bad signature is 400; a bare chain that fails `validate_at` is 400.

Tests: `admin_api.rs` cases for each; a comparison test between the dry run and the AuthZEN route over a small table of calls (allow, `policy_deny`, `capability_denied`, `tool_not_in_catalog`).

### PR 4: Console listener and hardening

Changes: `[admin_ui]` config section with `check_listen` mirroring `MetricsSection`; a second router with the read routes (and write routes when `allow_write`); security-header middleware; JSON content-type requirement on console `POST`s; a placeholder `index.html` served from the embedded table; `serve` starts the listener like the metrics task.

Acceptance:
- Disabled by default; enabled on loopback starts; off loopback without `allow_public` refuses to start with a clear message.
- `GET /admin/ui/` returns 200 HTML with the exact CSP and other headers; unknown asset paths 404; assets have correct `Content-Type`.
- `POST /admin/leases/x/revoke` on the console listener is 404 with `allow_write = false` and works with `true`.
- A request with `Origin: https://evil.example` gets no `Access-Control-*` headers.
- `/admin/root-token` is never mounted on the console listener.

Tests: config unit tests in `config.rs`; router tests in a new `crates/attenuo-server/tests/admin_ui.rs`.

### PR 5: Console pages (v1)

Changes: `crates/attenuo-server/ui/` with `index.html`, `app.js` (hash routes: `#/audit`, `#/entry/{seq}`, `#/lease/{id}`, `#/policy`, `#/verify`), `app.css`; the reason-code explanation table; login and lock; the five screens of section 1.

Acceptance:
- Every screen works against a server started with `config/example.toml` plus `[admin_ui] enabled = true`.
- An audit record whose `tool` is `<img src=x onerror=alert(1)>` shows as literal text and creates no `img` element.
- Reload of the page asks for the token again; nothing appears in Web Storage or cookies.
- Revoke shows the preview count, needs the typed suffix and reason, and shows the server's count after.

Tests: a Rust unit test that scans every embedded `.js` asset for `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`, `new Function`, `javascript:` and inline `on*=` in the HTML; `scripts/admin-ui-smoke.sh` (start the server, `curl` the page and assert headers, `curl` each admin endpoint with and without the token) run in the `demo` CI job. A Playwright test for the XSS record and the revoke flow, kept outside required CI at first (see question 5).

### PR 6: Docs, threat model, ADR

Changes: `docs/guides/admin-console.md` (enable, reach over SSH tunnel, what each screen shows and cannot show); update the route table in `crates/attenuo-server/src/lib.rs` docs and in `docs/design/server.md` (routes and Known limits); new SR entries in `docs/spec/threat-model.md` for the console listener and the browser token; ADR-0008 moved to `accepted`; `docs/decisions/README.md` index row; CHANGELOG entry.

Acceptance: `mdbook build` and `scripts/check-links.py` pass; the guide's commands run as written.

### As built: browser smoke test

`scripts/console-smoke.sh` is the Playwright test PR 5 deferred, and it runs in CI as the `console-browser` job of `ci.yml`. It starts the server with `examples/github-leak-demo/config.toml` plus `[admin_ui] enabled = true` and `allow_write = true`, then `tests/console/console.test.cjs` (Node's `node:test`, no other dependency than Playwright) fills the log with the `attenuo` CLI: a delegation chain with a `distinct` run limit, a policy denial, a `budget_exhausted` denial, a `capability_denied` denial, a revoked lease, one approval granted and used, and one left pending. In one headless Chromium page it logs in and visits the audit explorer (with and without a filter), both decision views (verdict, chain, run-limit panel, token decoder), the lease tree with the revoke dialog, the coder's lease, the approvals list and both approval pages (granting the pending one), the policy page (check and three dry runs) and the Verify page (verify and sign). On each page it checks the dark and the light theme: text contrast at least 4.5:1, no sideways scroll, a different background, and a full-page screenshot. A second page checks that a system light preference starts in the light theme, and a third, on a second server whose console listener has `allow_write = false`, that a revocation is refused there (see [revoke by session](#as-built-revoke-by-session)). Across the run it allows no console error or warning, no page error, no failed or 4xx/5xx request and no `securitypolicyviolation` event; a separate page proves the recorder works by adding an inline style that the CSP blocks. The lease page's node list, states, revoke count and limit figures are compared with `attenuo lease tree` for the same lease.

Console sign-in has its own file, `tests/console/signin.test.cjs`, against two real servers with sign-in on, each with the fake identity provider of `examples/console_sso.rs` (see [Cookie mode](#cookie-mode-console-sign-in-experimental)).

Run it with `scripts/console-smoke.sh` after `npm ci` and `npx playwright install --with-deps chromium` in `tests/console/`. `ATTENUO_BIN_DIR` reuses prebuilt binaries; `CONSOLE_SMOKE_SHOTS=DIR` keeps the screenshots, which are never committed.

### As built: revoke by chain and by user

The lease page also revokes through `POST /admin/leases/revoke` (see the [HTTP API](../reference/http-api.md#revoke-by-user-or-chain)), next to the per-lease Revoke:

- **Where the selectors come from.** `GET /admin/leases/{id}/tree` gives every node and ancestor `chain_id` (the chain's first-hop lease, the same as `root`) and `subject`, the originating user the server recorded when it issued the lease. The subjects of the whole tree come from one `LeaseRegistry::subjects` call (one lock; on the file store, `IN (...)` queries of 64 ids), not one query per node. A lease registered before the server recorded subjects has `subject: null`.
- **Actions.** "Revoke chain…" is always shown, with the page's `chain_id`. "Revoke all for <subject>…" is shown only when the page's own lease has a subject; the label cuts the subject at 32 characters and the title carries all of it. The page lists the subject as "Originating user", or says it was not recorded.
- **Dialog.** One dialog does three steps. It posts the selector with `?preview=true` (nothing is written) and shows the selector, `matched_count` and `revoked_count`, the first 8 ids of `matched` and of `revoked` as links, and a note when `truncated` is set. Then it asks for a reason (default `revoked by admin`) and a typed confirmation: the last 6 characters of the chain id, or for a user the number of leases that change. Revoke stays disabled until both are filled and while the preview found nothing. The result shows the counts, the revoked ids, the count the preview gave and the `audit_id` as a link to `#/record/{id}`, then the page reloads the tree behind the dialog. Focus goes to the reason field when the preview arrives and to Close on the result. Escape removes the dialog, and so does any page change (the router's rule from the browser smoke test). The per-lease Revoke and this dialog share one modal helper.
- **Text only.** The subject is caller-controlled (an IdP `sub`). It is set only as text nodes and attribute values through `h()`, as every other record field is.
- **Console listener.** The preview needs no write access, so `POST /admin/leases/revoke` is mounted on the console listener without `allow_write`, where it serves only `?preview=true` and answers a revocation with 404. With `allow_write = true` the whole route is mounted. Both need `Content-Type: application/json`, like every console `POST`.
- **Tests.** Rust: `nodes_carry_their_chain_id_and_originating_user`, `a_lease_registered_before_subjects_has_a_null_subject` (`tests/admin_leases.rs`), `selector_preview_is_served_without_allow_write_but_revocation_is_not`, `selector_revocation_works_on_the_console_with_allow_write` (`tests/admin_ui.rs`), and `subjects_in_one_call_agree_with_subject_per_lease`, `subjects_of_a_long_list_are_read_in_chunks` in `attenuo-audit`. Browser (`tests/console/`, where the smoke config gives bob and carol root grants): "lease page: revoke the whole chain through the preview dialog", "lease page: revoke every lease of the originating user", "selector dialog: Escape and leaving the page close it". Each preview is compared with `attenuo lease revoke --preview`, and each revocation is followed to its audit record page.

### As built: revoke by session

The lease page has a third selector action, "Revoke by session…", for `{"session": "<Mcp-Session-Id>"}` ([HTTP API](../reference/http-api.md#revoke-by-session)). It is shown on every lease page, since the session id is typed in and may resolve to any chain, not the page's.

- **Steps.** The dialog first asks for the raw session id (a free-text field; Preview stays disabled while it is empty). Preview posts it with `?preview=true` and then shows the same form as the other selectors, with the selector as `session <session_tag>` and a "Chains" row listing the `chain_ids` the server resolved, as links. A session the server never recorded answers with empty lists: the dialog says "No chains are recorded for this session id" and why that can be, Revoke stays disabled, and "Another session id" goes back to the first step. The confirmation is the number of leases that change, as for a user. The result shows the tag, the chains, the counts and the audit record link, and the tree behind the dialog reloads.
- **The raw id.** A session id grants use of the session, so the console treats it like the admin token. On submit the field is cleared and removed from the DOM; the id stays only in the dialog's closure, for the preview and revoke bodies, and is gone when the dialog closes. It is never put in a URL, a link, a notice or an error message; everything the dialog shows comes from the server's answer, which carries only `session_tag` (the first 12 hex characters of its SHA-256) and `chain_ids`. A failed preview goes back to an empty field.
- **Console listener.** Nothing new: the route is the one the other selectors use, so the preview is served without `allow_write` and a revocation there is a 404, which the dialog reports as "Writes are disabled on this listener".
- **Tests.** Rust: `session_revocation_on_the_console_previews_without_allow_write_and_revokes_with_it` (`tests/admin_ui.rs`: unknown session, a bound one, the raw id never in a response body, 404 without `allow_write`, revoked with it). Browser: "lease page: revoke by session, previewing an unknown id first" (unknown id shows no chains; the fake upstream's session, which alice's run opened, is compared with `attenuo lease revoke --session --preview`, revoked and followed to its audit record; the raw id is checked absent from the DOM and URL at each step) and "revoke by session on a console without allow_write: preview yes, revoke refused". For the last one `scripts/console-smoke.sh` starts a second server from the same demo config on its own ports and the same fake upstream, with `allow_write = false`; the test mints a root there, makes one call to bind the session, and checks that the dialog's revoke is refused and the lease stays active.

Open: the console cannot show the user action for a lease without a recorded subject, even when other leases of its chain have one.

## 6. Open questions

1. **Token in the browser: header-only in memory, or a session cookie?** Recommended: header-only for v1, because it adds no auth code and no CSRF surface; switch to a `__Host-`, `HttpOnly`, `SameSite=Strict` session with CSRF token when per-operator admin auth exists.
2. **Separate console listener, or `/admin/ui/` on the main listener?** Recommended: separate, opt-in, loopback by default, like `[metrics]`. It keeps the console off the proxy's origin and lets the server enforce read-only.
3. **Should the dry-run evaluator write an audit record?** Recommended: no. Admin reads are not audited today, and a `decision` record for a call nobody made would blur what the log means. Revisit when admin actions carry an operator identity.
4. **Allow writes from the console in v1 at all?** Recommended: yes, behind `allow_write = true` (default false), with both revoke and reload; revoke is the reason operators will open the console during an incident.
5. **Playwright in CI?** Recommended: not in required CI for v1. The asset scan and the `curl` smoke cover the security properties with no Node dependency in the Rust pipeline; run Playwright locally, or add it later as an optional job next to the TypeScript SDK job.
