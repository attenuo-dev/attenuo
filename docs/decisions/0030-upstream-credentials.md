---
status: accepted
date: 2026-12-22
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0030. The proxy sends an upstream's credential only for tokens that hold a capability for it

## Context and Problem Statement

An `[[upstreams]]` entry has a name and a URL. A real MCP server (GitHub, Slack, a company API) also wants a credential: a bearer token or an API key header. The proxy never forwards the agent's `Authorization` header, because that is the agent's attenuo token, and it forwards no other header of the agent except `Accept`, `Content-Type` and `Last-Event-ID`. (Amended 2026-11-29: also a well-formed `Mcp-Protocol-Version`, inserted by the proxy as it inserts the checked `Mcp-Session-Id`; see the follow-ups.) So today an upstream that checks a credential cannot be used through attenuo at all, unless it trusts the proxy by network placement. The only way out is to give the agent the upstream's credential, and then the agent could call the upstream directly, around attenuo. That defeats the point: the agent should hold only its narrow attenuo token, and the proxy should add the upstream's credential to the requests it sends for that token: a tool call once the policy has allowed it, and the requests that carry no decision (`initialize`, the lists, notifications, the listen stream) only for a token that may use that upstream at all.

This was one of the main things stopping adoption. How should the proxy hold and send an upstream's credential, without the secret leaking into the places attenuo writes things (logs, audit, metrics, traces, admin answers), and without sending it anywhere but the upstream?

## Decision Drivers

- The agent never holds the upstream's credential, and the upstream never sees the agent's attenuo token.
- Nothing the agent sends can replace the credential, or travel next to it in the same header.
- A call the policy denies sends nothing upstream.
- A token that holds no capability for an upstream gets nothing sent there with its credential, on any path: not a tool call, and not `initialize`, a list, `ping`, a notification, a `GET` stream or a `DELETE`, which carry no decision.
- The credential goes only to the configured URL: no redirect carries it elsewhere, no forward proxy of the environment sees it in cleartext, and it does not cross the network in cleartext unless the operator says so.
- The secret is not in the config file, and it is in no log line, error message, audit record, metric, trace, admin answer or `Debug` output.
- Follow the repo's existing secret handling: `secret_env` names an environment variable (`[approvals.notify]`), files with a secret follow the TLS private key rule, `allow_insecure_http` is the opt-in for plain `http://` (`[server]`).
- No new dependency. The hash of every existing audit record stays the same.

## Considered Options

- A. Forward the agent's own `Authorization` (or a second header) to the upstream.
- B. A static credential per upstream, from an environment variable or a file, added by the proxy to every request it sends to that upstream.
- C. B, and also an inline `secret` key in the config file.
- D. Per-user upstream tokens, or an OAuth token exchange to the upstream for each call.

## Decision Outcome

Chosen option: B.

**The configuration.** A table under the upstream:

```toml
[[upstreams]]
name = "github"
url = "https://mcp.example.com/mcp"

[upstreams.credential]
kind = "bearer"                                  # Authorization: Bearer <secret>
secret_path = "/run/secrets/github-mcp-token"    # or secret_env = "GITHUB_MCP_TOKEN"
```

`kind = "header"` with `header = "X-Api-Key"` sends `X-Api-Key: <secret>`; with `header = "Authorization"` it sends an `Authorization` value in another scheme (`token ...`, `Basic ...`). Exactly one of `secret_env` and `secret_path`. A table rather than flat keys on the upstream, because it groups what belongs to the credential and leaves room for other kinds later without more keys on `[[upstreams]]`. `secret_env` is the name `[approvals.notify]` and `[leases.notify]` already use. It holds a variable's name, and a value that is not one (`[A-Za-z_][A-Za-z0-9_]*`, at most 64 characters) refuses to start. That catches only some secrets written there by mistake: a classic 40-character `ghp_` token, an `sk_live_` key or 32 hex digits starting with a letter pass as names. So the value of `secret_env` is printed nowhere, whether it passes or not: a refusal says "the variable named by secret_env", `Debug` of the configuration prints `[redacted]`, and its serialization (what the reload routes digest to tell a changed section) holds `sha256:<hex>` of the name, which changes when the name does. No start-up line lists the variables either; an operator finds which variable an upstream reads in the config file. `secret_path` follows the `*_path` names of the other files (`key_pem_path`, `ca_pem_path`).

**No inline secret (option C rejected).** The older `[audit.sink] bearer_token` and `[admin] token` take a value in the file, but the newer sections (`[approvals.notify]`, `[leases.notify]` with `headers` naming variables, `[[ext_authz]]` with a `secret_sha256`) do not. An upstream token is usually a long-lived, broad credential (a GitHub token, say), the most valuable thing in the file. A config file is copied, committed, pasted into issues and backed up; a variable or a mounted file is not. So there is no key for the value. A `secret = "..."` written by mistake is an unknown key and refuses to start. The start-up error then names its line and key and no longer quotes the line: `Config::load` and `Config::load_with_env` now report a TOML error as a reload already does (`toml_error_text`). This changes the text of every start-up TOML error (the line is no longer shown under it); the line number and key are still there.

**Reading the secret.** Once, at start, in `AppState::from_config` (`crates/attenuo-server/src/upstream_credentials.rs`), before storage is opened. The variable must be set, non-empty and UTF-8. The file is read with the TLS key reader (`tls::read_file` with the secret rule): a regular file, bounded in size, opened without blocking, and on Unix owned by the server's user with no bit for group or others, or by root with group read at most (PostgreSQL's `ssl_key_file` rule, as `[server.tls] key_pem_path`). The repo refuses a key file open to others rather than warn, so this refuses too. A Docker secret (root, mode `0444`) and a Kubernetes Secret volume (root, mode `0644` by default) fail that rule as they come; they pass with mode `0440` and the server's group (Docker's `mode`, `gid`; Kubernetes `defaultMode: 0440` with `fsGroup`), or the secret can be given as a variable instead. One trailing newline is dropped, because `echo` and editors leave one. The secret must then be 16 to 4096 bytes of printable ASCII (shorter is refused: too weak for an upstream's access, and it would make the echo check below withhold ordinary answers), with no space at either end and none at all for a bearer; a second line, a control character or a non-ASCII byte is refused. Every refusal names the upstream and the file, or says the variable is the one `secret_env` names; never the secret or that name. The buffers the secret is read into are zeroed when dropped (`zeroize`, already in the tree for the CLI). The one long-lived copy is the `HeaderValue` the proxy sends; it is marked sensitive (HTTP/2 does not put it in a compression table, and its `Debug` prints `Sensitive`), and it cannot be zeroed.

**What the proxy does.** The resolved credentials reach the proxy as `ProxyConfig::credentials`, each with the URL it was configured for. The proxy holds one `Upstream { url, credential }` per mount, and every request it sends there goes through one function, `Upstream::request`, which sets the credential header last with `HeaderMap::insert`, replacing any header of that name. That covers `initialize`, list requests, allowed calls, notifications, the `GET` listen stream, the session `DELETE` and the `DELETE` the proxy sends for a session it refused (all of which a real upstream checks).

**When the credential is sent.** For an upstream with a credential, every request the proxy forwards goes out with it, so the proxy forwards a request there only for a token that may use that upstream. A tool call (and `resources/read`, `prompts/get` and the other decided methods) is sent only after the policy allowed it, as for any upstream. The requests that carry no decision (`initialize`, `ping`, `logging/setLevel`, the list methods, `resources/unsubscribe`, notifications, replies to the server's requests, the `GET` listen stream and the session `DELETE`) are sent only when the token holds a capability whose server pattern matches the upstream, in every hop of its chain (`CapabilitySet::names_server`, the server match the decision pipeline makes first for a tool call). Each hop narrows its parent, so a delegated token whose own hop has no capability for the upstream is refused even when its parent had one. A token without such a capability gets HTTP 403, JSON-RPC `-32003`, `data.reason` `capability_denied` (the reason a tool call it may not make gets) with `data.decision_id` and `X-Attenuo-Decision-Id`, for the whole request, before its body is read; and a `deny` record with tool `http.POST`, `http.GET` or `http.DELETE`, as for a session mismatch. The check is before the session check, so the record does not depend on the session id. These records are not bounded by the record window: a token holder can add one per request, as with tool calls it may not make. Only tokens that verified are recorded; a request without a valid token is a `401` and sends nothing. An upstream without a credential is not gated this way: what it receives is what it received before this ADR, including the undecided requests of tokens for other servers (they carry no credential there). The `DELETE` the proxy sends itself for a session it refused follows a request that passed the gate. A credential resolved for another URL is not used, and an upstream whose configuration names a credential without a resolved one is not mounted (its path answers `404 unknown_server`), so a library caller that forgets to resolve does not send calls without the credential the configuration asks for.

**The agent's headers, before and after.** Before: the proxy forwarded `Accept`, `Content-Type`, `Last-Event-ID` and its own checked `Mcp-Session-Id`, and dropped every other header, `Authorization` included. After: the same, plus the configured credential. (Amended 2026-11-29: the proxy now also inserts the agent's `Mcp-Protocol-Version` when it is one header of shape `YYYY-MM-DD`; the name stays reserved, so it cannot be a credential header.) (Amended 2026-12-10: the proxy no longer forwards the agent's `Content-Type`. It sends `Content-Type: application/json` on every `POST` it forwards, and none on `GET` and `DELETE`, so an agent cannot make the upstream decode the body with another `charset`; the name stays reserved.) A header name the proxy forwards or sets itself, one HTTP owns (`Host`, `Content-Length`, `Content-Encoding`, `Transfer-Encoding`, `Expect`, `Range`, `Via`, the hop-by-hop headers), `DPoP`, `Proxy-Authorization` and `X-Attenuo-*` cannot be a credential header, so no header of the agent can share a name with the credential. Tests check that the agent's attenuo token reaches no upstream, with and without a credential, and that an agent's `X-Api-Key` loses to the configured one.

**Only to the configured URL.** The upstream client never follows redirects (SR-02), so a `307` to another host carries nothing there; a test checks the redirect target receives no request. The URL must be `https://`, or `http://` to a loopback host (`localhost`, `127.0.0.0/8`, `[::1]`), the rule the JWKS and SPIFFE bundle fetches use. Plain `http://` to any other host refuses to start unless `allow_insecure_http = true` in the credential's table, which logs a warning at start; set on an `https://` or loopback URL it refuses, since it would do nothing (as `[server] allow_insecure_http` with `[server.tls]`). A URL with user info refuses too: it would be a second credential, sent by the HTTP client as Basic auth.

**No forward proxy of the environment, and `localhost` pinned.** The upstream client honours `HTTPS_PROXY`, `HTTP_PROXY` and `ALL_PROXY` (reqwest's default), loopback hosts included. A forward proxy sees a plain `http://` request whole, credential included. So the requests to an upstream with a credential whose URL is `http://`, or whose host is loopback whatever the scheme, use a second client built with `no_proxy()`: they go straight to the upstream whatever the environment says. An `https://` upstream off loopback keeps the environment's proxy, which sees only the host and port in `CONNECT`. The same client connects `localhost` to `127.0.0.1` and `[::1]` itself (`resolve_to_addrs`, as the JWKS client does for SR-107), so the system resolver cannot send a credential meant for loopback elsewhere. Upstreams without a credential keep the shared client as before.

**An upstream that echoes the credential.** An upstream that copies its request headers into an answer (a debugging tool, an error page that quotes the request) would hand the secret to the agent. For an upstream with a credential the proxy searches every answer for the secret byte for byte, in linear time:

- the response headers it forwards (`Content-Type`, `Mcp-Session-Id`, `Mcp-Protocol-Version`, `Cache-Control`);
- every body it does not stream: the proxy reads each such body whole (up to `[proxy] max_upstream_body_bytes`; a longer one is `502` `upstream_body_too_large`, where an upstream without a credential would have it streamed through) and searches the raw bytes and, for JSON, the body re-encoded, so a copy written with JSON escapes (`\/`, `\u0041`) is found too. That covers answers to tool calls and list requests, to `initialize`, `ping`, notifications and client replies, to decided methods that are not labelled (`resources/subscribe`, a vendor method), error bodies, and the bodies of `GET` errors and `DELETE`;
- each event of an SSE stream (the `GET` listen stream, an SSE answer to a `POST`), as relayed; an event the list filter rewrites is searched re-encoded, others as the upstream wrote them.

A header or body that holds it is replaced by HTTP 502, `-32005`, `upstream_invalid_response`; in an SSE stream the event that holds it is replaced by that error as one event, and the stream ends. The allowed calls the withheld answer was for are struck from the calls the proxy awaits, so a later answer in the session is not taken for theirs. Each is an `error` log line naming the upstream, never the secret, and a count in `proxy_upstream_credential_echoes_total`. This is best effort. A copy in another encoding (base64, percent-encoding, a JSON escape inside an SSE event relayed unchanged, a `"` or `\` in the secret, which JSON always escapes) passes, and so does a copy split across SSE events, or across headers and the body. An allowed call whose answer is withheld was still decided and sent. The search is not constant-time: how long an answer takes says a little about where a partial match stopped, which is of no use for a secret of 16 bytes or more that only a full match reveals.

**Reload.** No reload route reads `[[upstreams]]`, so the credential does not reload: a new secret, a changed file or a changed table takes a restart. The agent and key reloads already list `[[upstreams]]` under `restart_needed` when that section of the file changed. A changed secret file or variable does not show there, because the file only names it.

**The audit record.** The marker is on decided calls only. An allowed decision on a call to an upstream with a credential gets `"upstream_credential": "bearer"` (or `"header"`): the kind, never the value or the header name. The proxy sets `ToolCall::upstream_credential`, which is not serialized and not read from input; `DecisionRecord::new` copies it on an allow only, and `with_kind` drops it for any kind but `decision`, so a `tool_result`, an approval record or a deny never has it. A decision asked by an external gateway (`/ext-authz/v1/mcp/{server}`) never has it either, because the gateway forwards the call, not the proxy. The undecided requests above carry the credential and write no record when they pass the gate, so no record shows that `initialize`, a list, a notification, a `GET` or a `DELETE` went out with it. The member is omitted when absent, so every existing record keeps its bytes and hash; `crates/attenuo-audit/tests/audit.rs` pins the golden record's hash unchanged and the hash of a record with the member (checked by hand against the hash construction).

### Consequences

- Good, because an agent can use an upstream that checks a credential without ever holding it, and the upstream sees only the proxy's credential.
- Good, because the secret is never in the config file, and a mistyped inline one does not reach the start-up error.
- Good, because the audit log shows which allowed calls went out with the proxy's credential.
- Bad, because a new long-lived secret now lives in the server's process and on its disk or in its environment. Whoever can read the server's files, environment or memory gets the upstream credential, with all the access it carries, for every user; see the [threat model](../spec/threat-model.md).
- Bad, because every caller of an upstream uses the same credential: the upstream cannot tell users apart, and its own audit names the proxy's account. attenuo's audit log is the one that names the user.
- Bad, because a changed secret takes a restart, and nothing warns that the file or variable changed.
- Bad, because an older build cannot verify a log that holds a record with `upstream_credential`: it reads the record without the member, so the hash it computes does not match. This happens only once a credential is configured. Readers of the log are upgraded with the server.
- Neutral, because the public Rust API gains `UpstreamConfig::credential`, `ProxyConfig::credentials`, the `credential` module, `ToolCall::upstream_credential` and `DecisionRecord::upstream_credential`; code that builds those structs with literals must add the field.
- Neutral, because the start-up error of a malformed config file no longer quotes the line it refused.

### What this does not cover

- A compromised or hostile upstream gets the credential it was configured with, as any client of it would, and can send it on: to anyone it likes, and to the agent, by putting it in an answer. The echo check above stops a copy byte for byte in the forwarded headers and in every body; a copy in another encoding, or one split across SSE events, reaches the agent, which can then call the upstream directly. The credential should be one that upstream issued, for that upstream only, and an upstream that reflects request headers should not be given one.
- An `https://` upstream off loopback goes through the environment's forward proxy when one is set. The proxy sees the host and port, and the credential only if it terminates TLS with a certificate the server trusts.
- The echo check as an oracle. An agent with a tool whose answer reflects its input could try values and see which answers are withheld. Only a full, exact match of the secret triggers, so for a secret of 16 bytes or more with real entropy this gives nothing: it confirms a guess of the whole secret and nothing less.
- Which upstreams have a credential. Any valid token learns it: a request from a token without a capability for such an upstream gets `403` `capability_denied`, where an upstream without a credential would answer. The upstream names themselves were already visible, through the `404` `unknown_server` any caller gets for a name that is not mounted.
- A plain `http://` upstream with a credential no longer goes through the environment's forward proxy. A network where plain HTTP must leave through one cannot reach such an upstream; use `https://`.

### Follow-ups (out of scope)

- Per-user upstream tokens: the user's own token for the upstream, so the upstream can tell users apart.
- OAuth token exchange to the upstream (RFC 8693, or the MCP authorization flow) per call or per run.
- Token refresh: a short-lived upstream token renewed by the server.
- Secret managers: Vault, cloud KMS and secret stores, read directly rather than through a file or variable.
- Reloading a credential without a restart.
- Done (after this ADR): `Mcp-Protocol-Version` is forwarded to the upstream on `POST`, `GET` and `DELETE`, for every upstream. It does not join `FORWARD_REQUEST_HEADERS`: the proxy inserts the one value it checked (exactly one header, `YYYY-MM-DD` in ASCII digits), and drops anything else, as before. The name stays reserved, so a credential cannot use it. See the [HTTP API reference](../reference/http-api.md#mcp-proxy).
- MCP revision 2026-07-28. The proxy implements the Streamable HTTP transport of MCP revisions 2025-03-26 to 2025-11-25: sessions (`Mcp-Session-Id`), the `GET` listen stream and the session `DELETE`. It does not support revision 2026-07-28 yet: it does not forward the `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` headers that revision requires, and that revision has no sessions, `GET` stream or `DELETE`. The Python and TypeScript SDKs do not send `Mcp-Protocol-Version`.

### Confirmation

- `crates/attenuo-proxy/tests/upstream_credentials.rs`, over real sockets with a fake upstream that records every header it receives:
  - `an_allowed_call_carries_the_bearer_and_never_the_agents_token`, with `initialize` and `tools/list`, and the record naming `bearer`;
  - `a_denied_call_sends_nothing_and_records_no_credential`;
  - `an_agents_header_of_the_same_name_does_not_win`;
  - `without_a_credential_no_authorization_reaches_the_upstream`;
  - `get_delete_and_the_proxys_own_delete_carry_it`;
  - `a_redirect_does_not_carry_the_credential`;
  - `a_credential_resolved_for_another_url_is_never_sent`;
  - `the_configs_debug_never_shows_the_secret`.
- `crates/attenuo-proxy/tests/upstream_credential_gate.rs`, over real sockets:
  - `a_token_without_a_capability_for_the_server_sends_nothing_there`: a token for `jira` only, and a delegated token narrowed to `jira`, send `initialize`, `tools/list`, `logging/setLevel`, `ping`, a notification, a client reply, a batch, a `tools/call`, a `GET` and a `DELETE` to the credentialed `github`; each is `403` `capability_denied` with a record, and the upstream receives nothing;
  - `a_token_with_a_capability_for_the_server_works_on_every_path`, for a root token and a narrowed child;
  - `an_upstream_without_a_credential_keeps_its_behaviour`;
  - `an_unauthenticated_request_sends_nothing_upstream` (`POST`, `GET`, `DELETE`, no token or a bad one);
  - `a_header_credential_in_authorization_replaces_the_agents_bearer`;
  - `an_answer_that_echoes_the_secret_is_withheld` (JSON and SSE) and `an_answer_without_the_secret_is_untouched`;
  - `an_unlabelled_or_plain_answer_that_echoes_the_secret_is_withheld`, `a_forwarded_response_header_that_echoes_the_secret_is_withheld`, `an_escaped_copy_in_a_json_answer_is_found` (a secret with `/`, written `\/`) and `a_withheld_answer_strikes_its_call`;
  - every `403` of the gate is checked to carry no `WWW-Authenticate`, with challenges configured.
- `crates/attenuo-proxy/tests/upstream_credential_env_proxy.rs`: with `HTTP_PROXY` and `ALL_PROXY` pointing at a dead port, credentialed upstreams at `http://127.0.0.1` and `http://localhost` are reached directly, and an upstream without a credential is not (the control).
- Unit tests in `crates/attenuo-proxy/src/proxy.rs`: the gate needs the server in every hop (a forged chain whose root names only `jira` and whose last hop names `github` is refused); the credential is inserted last and replaces every value of its header; `localhost` is pinned to loopback whatever the resolver says; which URLs go direct.
- `crates/attenuo-proxy/tests/upstream_credential_logs.rs`: no log line, of any crate at `TRACE`, holds the secret.
- `crates/attenuo-server/tests/upstream_credentials.rs`, a server started from its TOML file: a token for another server is refused `capability_denied` on `initialize`, `tools/list`, `ping`, a notification and a `GET`, with records, and the upstream receives nothing; a file secret and an environment secret each reach their own upstream on allowed calls only; a missing variable, an empty or oversized file, a second line, a file open to others, a missing source, an inline `secret` key and plain `http://` off loopback each refuse to start without echoing the secret; `allow_insecure_http` lets the last start.
- `crates/attenuo-server/tests/upstream_credentials_redaction.rs`: the secret is in no log line, in no answer of `GET /admin/audit`, `/admin/audit/records/{id}`, `/admin/whoami`, `/admin/audit/verify`, `/readyz` or `/healthz`, in no metric, in no byte of the audit database file, and in no `Debug`, serialization or section digest of the configuration; the audit log names `bearer` and `header` on the allowed calls and nothing on the denied one.
- Unit tests in `crates/attenuo-proxy/src/credential.rs`, `crates/attenuo-server/src/upstream_credentials.rs` and `crates/attenuo-core/src/decision.rs`; the golden hashes in `crates/attenuo-audit/tests/audit.rs`.
- The guide's `curl` against `fake_mcp --require-header` ([Integrating MCP clients](../guides/integrating-mcp-clients.md#giving-the-upstream-its-own-credential)).

## Pros and Cons of the Options

### A. Forward the agent's credential

- Good, because it needs no configuration in attenuo.
- Bad, because the agent then holds the upstream credential and can call the upstream around attenuo, which is what attenuo exists to prevent.

### B. A static credential per upstream, from a variable or a file

- Good, because the agent never holds it, and it fits how the repo already handles secrets.
- Good, because it covers the common case: one service account or API key per upstream.
- Bad, because it is the same for every user, and changing it takes a restart.

### C. B with an inline secret

- Good, because it is the easiest to try.
- Bad, because the most valuable secret of the deployment would sit in a file that is copied and committed.

### D. Per-user tokens or token exchange to the upstream

- Good, because the upstream could tell users apart and each token could be narrow.
- Bad, because it needs a token store, a refresh path and a per-upstream OAuth flow; it is the follow-up, not the first step.

## More Information

Related: [ADR-0001](0001-separate-enforcement-layer.md) (the separate enforcement layer), the redirect rule of the [threat model](../spec/threat-model.md) (SR-02), and the TLS key file rule of [ADR-0018](0018-native-tls-listener.md). The keys are in the [configuration reference](../reference/config.md#upstreamscredential), and the record member in the [audit log](../concepts/audit-log.md#what-a-record-holds).

The follow-up for a token of the user (option D) is [ADR-0046](0046-per-user-upstream-credentials.md). Its first step is built, as experimental ([guide](../guides/per-user-credentials.md)).

2026-12-25: [ADR-0049](0049-loopback-hosts-without-a-proxy.md) (proposed) would replace one sentence of "No forward proxy of the environment, and `localhost` pinned", the one about upstreams without a credential.

2026-12-26: ADR-0049 is accepted and replaces that sentence. The change for upstreams without a credential follows in its own pull request; until then the code does what this ADR says.

2027-01-01: built. An upstream without a credential on a loopback host uses the client this ADR describes for one with a credential; on any other host it keeps the shared client. The test `upstream_credential_env_proxy.rs` now names a proxy that notes its requests, and its control is an upstream on another host.
