# attenuo (Python SDK)

Python client for the [attenuo](https://github.com/attenuo-dev/attenuo/blob/main/README.md) authorization server: exchange delegation tokens, attenuate capabilities, call MCP tools through the enforcing proxy, handle denials, renew leases, and read the audit log.

**Status: pre-alpha**, like the server. Version 0.6.0, released together with attenuo 0.6.0: the SDK carries the server's version number, follows that release's wire format and will change with it. It is on PyPI.

```sh
pip install attenuo             # runtime dependency: httpx
pip install 'attenuo[verify]'   # adds cryptography, for Client.inspect(..., verify=True)
```

To work on the SDK itself, install it from a checkout with `pip install -e sdk/python`.

Python 3.10 or newer.

## Quickstart

Start a server with the example config (`[dev] allow_root_mint = true` for the dev root token) and an MCP upstream, as in [getting started](https://github.com/attenuo-dev/attenuo/blob/main/docs/guides/getting-started.md). Export the admin token the server was started with as `ATTENUO_ADMIN_TOKEN`, and the coder's client secret as `CODER_SECRET` (`coder-secret-change-me` in `config/example.toml`). Then:

```python
import os

from attenuo import AdminClient, Capability, Client, Denied, Prefix

URL = "http://127.0.0.1:8080"

# Development only: mint a root token for an asserted user. In production hop 0 comes from
# your IdP: client.exchange(id_token, "planner", ["github:*"], client_id=..., client_secret=...).
admin = AdminClient(URL, os.environ["ATTENUO_ADMIN_TOKEN"])
root = admin.mint_root_dev("alice", "https://idp.example", "planner", ["github:*"])

with Client(URL) as ob:
    # The planner hands the coder read_file on alice's public repos only.
    # The coder authenticates as itself with its [[agents]] secret.
    coder = ob.exchange(
        root,
        "coder",
        [Capability("github", "read_file", repo=Prefix("alice/public-"))],
        ttl_seconds=600,
        client_secret=os.environ["CODER_SECRET"],
    )
    print(coder.chain.agents, coder.lease)  # ('planner', 'coder') <lease id>

    ok = ob.call_tool(
        coder, "github", "read_file", {"repo": "alice/public-docs", "path": "README.md"}
    )
    print(ok.text, ok.decision_id)

    try:
        ob.call_tool(coder, "github", "create_issue", {"repo": "alice/public-docs", "title": "x"})
    except Denied as d:
        print("denied:", d.reason, d.decision_id)  # capability_denied, <audit record id>

    ob.renew(coder)  # keep the lease alive

admin.revoke_lease(root.lease, "session compromised")  # cascades to the coder
print(admin.audit_verify())  # VerifyReport(ok=True, entries=..., ...)
```

`AsyncClient` and `AsyncAdminClient` have the same methods; put `await` in front.

The clients and `discover_resource` use the proxy variables `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` (upper or lower case) as `httpx` reads them, but never for a loopback host (`localhost`, an address in `127.0.0.0/8`, `[::1]`): such a server is always reached directly, and with an `httpx` whose clients give no way to ensure that, making a client raises `RuntimeError`. No other host counts, not even `0.0.0.0` or `localhost.` with a dot at its end: write `127.0.0.1`. `httpx` reads the variables when a client is made, whatever its server, so a value it cannot use is an error there. An `httpx` client of your own, such as one you pass to `discover_resource`, keeps its own settings.

## What is in it

| Call                                                                                                 | Does                                                                                                                                                                                                                                                                                                                                                                                                              |
| ---------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Client(server_url, token=None, timeout=30, dpop_key=None)`                                                        | HTTP client for the server. `token` is a default bearer. `tls_ca_cert`, `tls_client_cert` and `tls_client_key` set a private CA and a client certificate ([TLS](#tls-a-private-ca-and-a-client-certificate)). |
| `exchange(subject_token, actor, capabilities, ttl_seconds=None, client_id=None, client_secret=None, subject_token_type=None, *, actor_token=None, may_act=None, client_assertion=None, resource=None)` | RFC 8693 exchange. Returns a `Token`. From a delegation token, `client_secret` is the actor's `[[agents]]` secret (`client_id` defaults to `actor`), which the server requires by default. From any other subject token, `client_id` and `client_secret` make it a hop-0 exchange of an IdP credential (`subject_token_type="...:id-jag"` for an ID-JAG). A parent token can be exchanged for a given actor once. `actor_token` (a workload-identity JWT such as a SPIFFE JWT-SVID from an `[[actor_trust]]` issuer) authenticates the actor instead of a secret, depending on `[token] actor_auth`; each one works for one exchange. `client_assertion` is a `private_key_jwt` assertion (RFC 7523) for an agent whose `[[agents]]` entry lists public keys (`jwks`), made with `DpopKey.load(path).client_assertion(agent_id, server_issuer)` from the key `attenuo key gen --client` wrote; it replaces `client_secret` (never both) and works for one request (the nonce retry and the `max_retries` retry send it again; see [Load refusals](#load-refusals)). `may_act` lists the agents allowed to exchange the new token next. `resource` (a string or a list, RFC 8707) binds the new token to those MCP endpoints, each the `resource` of the endpoint's protected resource metadata (`<public_url>/mcp/<server>`); a child keeps its parent's when it is left out, and may only name fewer ([ADR-0032](https://github.com/attenuo-dev/attenuo/blob/main/docs/decisions/0032-resource-indicators.md)). `Token.resources` lists them. At most 64, each at most 2,048 bytes, checked before anything is sent. |
| `renew(token)`                                                                                       | `POST /token/renew`. Returns `Lease(lease, expires_at, expires_in)`.                                                                                                                                                                                                                                                                                                                                              |
| `call_tool(token, server, tool, arguments, session_id=None)`                                         | `tools/call` through `/mcp/{server}`. Returns `ToolResult` (`.text`, `.content`, `.is_error`, `.decision_id`).                                                                                                                                                                                                                                                                                                    |
| `call_tool_with_approval(token, server, tool, arguments, *, on_approval=None, timeout=None, interval=2.0)` | `call_tool`; when the call needs an approval (`-32008`), calls `on_approval(err)`, waits for the grant, and retries the call once, with the grant's `approval_token` when it has one. `call_tool(..., approval_token=...)` sends a token yourself. See [Approvals](#approvals). |
| `get_approval(approval_id, token)`, `wait_for_approval(approval_id, token, *, timeout=None, interval=2.0)` | `GET /approvals/{id}` as the agent (same run, DPoP signed when the client has a key); `wait_for_approval` polls until granted and raises `ApprovalNotGranted` otherwise. |
| `grant_approval(approval_id, id_token)`, `decline_approval(approval_id, id_token)` | `POST /approvals/{id}` as the run's originating user, with their OIDC ID token as a plain bearer. Returns the decided `Approval`. See [Approvals](#approvals). |
| `list_tools(token, server)`                                                                          | `tools/list`, filtered by the proxy to what the token may call.                                                                                                                                                                                                                                                                                                                                                   |
| `initialize(token, server)`                                                                          | MCP `initialize`; returns the `Mcp-Session-Id`, if any.                                                                                                                                                                                                                                                                                                                                                           |
| `close_session(token, server, session_id)` | `DELETE /mcp/{server}`: ends the MCP session. `True` when the upstream closed it, `False` when it does not let clients close sessions (405). |
| `authzen_evaluate(token, server, tool, arguments)`                                                   | AuthZEN decision without calling the tool. A deny is a falsy `AuthzenDecision`, not an exception; on `approval_required` it also has `call_hash`, `approval_id` and `expires_at` (see [Approvals](#approvals)).                                                                                                                                                                                                   |
| `authzen_evaluate_batch(token, evaluations, *, semantic=None)`, `authzen_configuration()` | `POST /access/v1/evaluations`: several decisions in one request, one `AuthzenDecision` per call; and the AuthZEN discovery document. See [AuthZEN batches and discovery](#authzen-batches-and-discovery). |
| `authzen_search_action(token, server, arguments=None, *, page_token=None, limit=None)`, `authzen_search_action_iter(token, server, arguments=None, *, limit=None)` | `POST /access/v1/search/action`: the catalogued tools of `server` that an evaluation with these arguments would allow now, one `AuthzenActionPage` per page, or every `AuthzenAction` across pages. One `search` audit record, nothing charged. See [AuthZEN action search](#authzen-action-search). |
| `audit_keys()`                                                                                       | The public keys that verify the audit log, for [an export check](#verifying-an-audit-export-offline). No credential is sent. Not in version 0.6.0.                                                                                                                                                                                                                                                                  |
| `inspect(jwt, verify=False)`                                                                         | Decode a token. With `verify=True` fetch the JWKS and check the token's signature, `typ` (header and claim), `exp` and that `sub`/`act` match the chain.                                                                                                                                                                                                                                                          |
| `discover_resource(server_or_endpoint, response=None, *, www_authenticate=None, allow_other_server=False)` | The `resource` to pass to `exchange` for an MCP endpoint, read from the endpoint's RFC 9728 metadata and checked. Takes an upstream name (`"github"`) or an endpoint URL on the client's server, and the endpoint's `401` (or its `WWW-Authenticate` values). It only reads: nothing is exchanged. See [Finding the resource of an endpoint](#finding-the-resource-of-an-endpoint). |
| `AdminClient(server_url, admin_token)`                                                               | `revoke_lease`, `revoke_by_selector` (every lease of one user, chain or MCP session; see [below](#admin-revoking-by-user-chain-or-session)), `lease_status`, `refund_budget` (see [below](#admin-refunding-a-budget-charge)), `audit`, `audit_head` (reads `head` from `GET /admin/audit`, signs nothing), `audit_tail`, `audit_export` (iterator of JSON Lines objects; `kind=`, `chain_id=`, `tool=` and `decision=` filter), `audit_checkpoint` (explicit; signs and stores a checkpoint), `audit_verify`, `policy_reload`, `agents_reload` and `keys_reload` (see [below](#admin-reloading-agents-and-keys)), `audit_prune_plan`, `audit_prune` and `audit_anchors` (see [below](#admin-pruning-the-audit-log)), `mint_root_dev`, the approval calls (`approvals`, `approval`, `grant_approval`, `decline_approval`); and the read-only console helpers below (`audit_query`, `audit_iter`, `audit_entry`, `audit_record`, `audit_checkpoints`, `lease_tree`, `policies`, `policy_check`, `policy_evaluate`, `whoami`).                                                                                                                       |

`Token` carries `jwt` (also `str(token)`), `lease`, `expires_at`, `chain` (user, hops, capabilities per hop), and `verified`. `repr` does not print the JWT. Everything decoded from a token is untrusted unless `verified` is true.

`AdminClient` talks to the admin API (`/admin/*`). A server with `[admin] listen` serves it on that address only, so give `AdminClient` that listener's URL, not the main one ([network exposure](https://github.com/attenuo-dev/attenuo/blob/main/docs/guides/deploying.md#network-exposure)).

### Admin: querying the audit log, lease trees, policies

These wrap the read-only operator routes the admin console uses. None of them signs, changes or audits anything.

```python
import os

from attenuo import AdminClient, AuditFilter

admin = AdminClient(URL, os.environ["ATTENUO_ADMIN_TOKEN"])

# Newest denials first. A filtered page can come back short (even empty) with next_cursor
# still set, so iterate rather than reading one page: audit_iter follows the cursor to the end.
for e in admin.audit_iter(AuditFilter(decision="deny", agent="coder"), order="desc"):
    print(e.seq, e.reason, e.tool)
page = admin.audit_query(AuditFilter(kind=["lease_renew"], lease=lease_id), limit=50)

detail = admin.audit_record(denied.decision_id)  # or admin.audit_entry(seq)
print(detail.lease_states, detail.covered_by_checkpoint, detail.policy_reloaded_after)

admin.audit_checkpoints(limit=20)  # stored checkpoints, newest first; never signs
for a in admin.approvals_iter(state="pending"):  # every pending approval, newest first
    print(a.approval_id, a.tool)
tree = admin.lease_tree(lease_id)  # what a revoke would reach: nodes, ancestors, would_revoke

admin.policies()  # the loaded set: path, sha256, loaded_at, {id: text}
admin.policy_check()  # lint the file on disk now; .ok means a reload would succeed
ev = admin.policy_evaluate("github", "read_file", {"repo": "alice/x"}, token=coder)
print(ev.decision, ev.reason, ev.policy_ids)  # no lease check, no audit record
```

| Call | Route | Returns |
| --- | --- | --- |
| `audit_query(filter=None, *, order="asc", from_seq=None, to_seq=None, cursor=None, limit=100)` | `GET /admin/audit` | `AuditPage(entries, next_cursor, head, not_asked_cursor)` |
| `audit_iter(filter=None, *, order="asc", from_seq=None, to_seq=None, limit=1000)` | `GET /admin/audit`, repeated | iterator of `AuditEntry`, following `next_cursor` until null |
| `audit_entry(seq)`, `audit_record(record_id)` | `GET /admin/audit/entries/{seq}`, `/admin/audit/records/{id}` | `AuditEntryDetail(entry, lease_states, covered_by_checkpoint, policy_reloaded_after, policy_reload_known)` |
| `audit_checkpoints(cursor=None, limit=None)`, `audit_checkpoints_iter(limit=None)` | `GET /admin/audit/checkpoints` | `CheckpointPage(checkpoints, next_cursor)`; the iterator yields every checkpoint, newest first |
| `lease_tree(lease_id, max_nodes=None)` | `GET /admin/leases/{id}/tree` | `LeaseTree(root, ancestors, nodes, would_revoke, truncated, user_windows, keys_unavailable, agents_unopened)`; `user_windows` is the run user's `LeaseUserWindows` (`None` for a run issued before the server kept issuers) |
| `whoami()` | `GET /admin/whoami` | `AdminIdentity(name, role)`: the operator the admin token belongs to (`admin` for the server's `[admin] token`) and its role |
| `policies()` | `GET /admin/policies` | `PolicySet(path, sha256, loaded_at, policy_ids, warnings, policies)` |
| `policy_check()` | `GET /admin/policies/check` | `PolicyCheck(ok, issues, differs_from_loaded, ...)` |
| `policy_evaluate(server, tool, arguments=None, *, token=None, chain=None, budget=None, session=None, approval=None, usage=None)` | `POST /admin/policies/evaluate` | `PolicyEvaluation(decision, reason, policy_ids, ..., token_expired, budget, limit, labels, usage, approval_by)`; `.allowed` |
| `approvals(chain_id=None, *, state=None, limit=None, cursor=None)` | `GET /admin/approvals` | `ApprovalPage(approvals, next_cursor)`, newest first (server default page 100, at most 500) |
| `approvals_iter(chain_id=None, *, state=None, limit=None)` | `GET /admin/approvals`, repeated | iterator of every matching `Approval`, following `next_cursor` |
| `approval(approval_id)` | `GET /admin/approvals/{id}` | `Approval` |
| `grant_approval(approval_id)`, `decline_approval(approval_id)` | `POST /admin/approvals/{id}` | `Approval` after the decision (`by = \"operator\"`); `ApiError` 409 when it is no longer pending |

`AuditFilter` fields are exact matches combined with AND: `kind` (one or a list), `decision`, `reason`, `subject`, `agent`, `lease`, `server`, `tool`, `chain_id`, and `since` / `until` (RFC 3339 strings or timezone-aware datetimes). Errors map as everywhere else: a 404 for an unknown seq, record or lease is an `ApiError` with `status == 404`, a bad filter is a 400 `invalid_request`, a bad cursor a 400 `invalid_cursor`. `AsyncAdminClient` has the same methods; the `*_iter` methods are async iterators there.

A server can keep audit records sealed, under a key the customer holds. No released server does yet. `AuditEntry.content` says what `record` of a sealed entry is: `opened`, or why the server did not open it (`key_unavailable`, `key_withdrawn`, `not_opened`, or `not_asked` in a page of the list, which asks for a bounded number of keys; `AuditPage.not_asked_cursor` then starts a page at the first of them). An entry that was not opened has `holds_record` false. Its `record` is only what the log keeps in the clear, with tags in place of names, so `tool` and `server` are `None`, and so is `dpop_bound`, which is not known. Do not read a member that is missing as "no". `AuditEntryDetail.policy_reload_known` is false when the server could not look for a policy reload: `policy_reloaded_after` is then `None` although there may have been one. `LeaseTree.keys_unavailable` is true when a key cannot be used now, so an `agent`, a `budget` or the `user_windows` may be `None` although there is a value. `agents_unopened` lists the leases whose `agent` cannot be read, each an `UnopenedAgent(lease_id, unopened)` that says why.

Every list pages with an opaque cursor ([Paging](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/http-api.md#paging)): pass a page's `next_cursor` back as `cursor` with the same filters, or use the `*_iter` methods, which do that and raise `AttenuoError` if the server ever repeats a cursor. `audit(from_seq, limit, *, cursor=None)` returns `(entries, next_cursor)`. A `limit` above the route's maximum is the server's 400, not clamped.

`audit_export(from_seq=1, to_seq=None, *, kind=None, chain_id=None, tool=None, decision=None)` takes the same four filters as `GET /admin/audit/export` (`decision` is `"allow"` or `"deny"`), combined with AND. The header of a filtered export has a `filter` member naming them, and [`verify_export`](#verifying-an-audit-export-offline) refuses it.

```python
denied = list(admin.audit_export(tool="token.exchange", decision="deny"))
assert denied[0]["filter"] == {"tool": "token.exchange", "decision": "deny"}
```

### Admin: a dry run with a stated budget

`policy_evaluate` reads the run's limit counters from the store unless you state them. `budget=` takes a `StatedBudget` (or the raw block as a dict) in the vocabulary of a `policy test` case's `budget`: `calls_remaining`, `amount_remaining`, `destination_new`, `limited`, and `limits`, single counters as `BudgetLimit(hop, kind, used, arg=None, max=None)`. Members left `None` are not sent. The server checks the counters with the same code a live call goes through, never touches the store and writes no audit record; a malformed block is its 400 `invalid_request`, raised as `ApiError`.

```python
from attenuo import BudgetLimit, StatedBudget

# The coder's token carries a `distinct` limit of one `repo` at hop 1. Is a second repo refused?
ev = admin.policy_evaluate(
    "github",
    "read_file",
    {"repo": "alice/public-other"},
    token=coder,
    budget=StatedBudget(limits=[BudgetLimit(hop=1, kind="distinct", arg="repo", used=1)]),
)
assert ev.reason == "budget_exhausted"
print(ev.limit)  # BudgetLimit(hop=1, kind='distinct', used=1, arg='repo', max=1)
print(ev.budget.source)  # "request"; "store" when no budget was stated
```

The answer's `budget` is an `EvaluationBudget(limited, calls_remaining, amount_remaining, destination_new, source)`, where a remaining figure is `2**63 - 1` when no limit of that kind matches. `limit` is set only on `budget_exhausted` and has the `BudgetLimit` shape, so it can be stated back as it came. `labels` (the run's output labels), `usage` (`context.usage`) and `approval_by` complete the picture the policy saw.

The other inputs the policy sees can be stated the same way, each instead of what the store holds for the run:

- `session=StatedSession(tainted_by=(), tainted=None, untrusted_args=(), args_contain_untrusted=None, index_incomplete=None)`: the run's output labels. `tainted` defaults on the server to whether `tainted_by` names a source, `args_contain_untrusted` to whether `untrusted_args` names an argument; `index_incomplete=True` is a run that has read more than the server indexed. The answer's `labels.source` is then `"request"`.
- `approval=StatedApproval(by="user" | "operator" | "policy")`: evaluate the call as a retry that carries a granted approval. The dry run never looks up or consumes a stored approval, so there is no id or token to pass. The answer's `approval_by` is then `by`.
- `usage=StatedUsage(calls=None, amount=None, destination_seen=None)`: `context.usage` (the server takes a member left out as 0 or `False`). The answer's `usage.source` is then `"request"`. With a stated `budget` and no `usage`, the usage is zero and also reported as `"request"`.

Each also takes the raw block as a dict, and members left `None` or empty are not sent. Nothing is checked in the SDK: an unknown member, a negative figure or an unknown approver is the server's 400 `invalid_request`, raised as `ApiError`.

```python
from attenuo import StatedApproval, StatedSession

# Would a create_issue ask for approval once the run has read a web page, and pass with one?
taint = StatedSession(tainted_by=["web/fetch"])
asked = admin.policy_evaluate("github", "create_issue", issue, token=root, session=taint)
print(asked.reason, asked.labels.source)  # approval_required request (with a taint rule loaded)
ok = admin.policy_evaluate(
    "github", "create_issue", issue, token=root, session=taint, approval=StatedApproval(by="user")
)
print(ok.decision, ok.approval_by)  # allow user
```

### Admin: revoking by user, chain or session

`revoke_by_selector` wraps `POST /admin/leases/revoke`: it revokes every unrevoked lease of one originating user, one delegation chain or the chain that opened one MCP session, each with its descendants, in one transaction. Give exactly one selector; anything else raises `ValueError` before a request is sent.

```python
admin.revoke_by_selector(user="alice@example.com", reason="laptop stolen")
admin.revoke_by_selector(chain_id=root.lease, preview=True)  # dry run: nothing written
r = admin.revoke_by_selector(session=session_id, reason="session hijacked")
print(r.selector)  # {"session_tag": "<12 hex>", "chain_ids": [...]}, never the raw id
print(r.matched_count, r.revoked_count, r.audit_id)
```

| Argument | Matches |
| --- | --- |
| `user` | every lease the server recorded for that originating `sub`, under any issuer |
| `chain_id` | that chain's first-hop lease and everything delegated from it (a lease with a parent matches nothing) |
| `session` | the raw `Mcp-Session-Id`; the server hashes it and revokes, as `chain_id`, each chain that opened the session through the proxy |

It returns a `SelectorRevocation`: `selector` (as the server shows it), `preview`, `matched`, `revoked` (matches first, then the cascade; each list cut at 10,000 ids, `truncated` says so), `matched_count`, `revoked_count`, `reason` and `audit_id`. With `preview=True` nothing changes and no audit record is written; `revoked` is what a revocation sent now would change, and `reason` and `audit_id` are `None`. Matching nothing is not an error: the lists come back empty, also for a session the server never recorded. The SDK never logs the session id and no error message it raises contains it. `revoke_lease(lease_id)` still revokes one lease by id; its `RevokeResult` carries the `audit_id` of the `admin.lease.revoke` record (`None` when the server could not write it). See [Revoke by user or chain](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/http-api.md#revoke-by-user-or-chain) for the server side.

### Admin: refunding a budget charge

An allowed call is charged to its run's limits before it goes upstream. When its effect did not happen (the upstream failed, or a person undid it), an operator can give the charge back, once, by the decision's id:

```python
import os

from attenuo import AdminClient, ApiError

admin = AdminClient(URL, os.environ["ATTENUO_ADMIN_TOKEN"])
try:
    r = admin.refund_budget(result.decision_id, "upstream returned 502")
    print(r.refunded, r.audit_id)  # counters credited; the admin.budget.refund record
except ApiError as e:
    print(e.status, e.error, e.detail)  # 409 already_refunded, 410 charge_pruned, 404 not_found
```

`refund_budget(decision_id, reason=None)` sends `POST /admin/budgets/refund` and returns `BudgetRefund(decision_id, refunded, reason, audit_id)`. `refunded` counts the run-limit counters credited; the run usage and per-user windows the decision charged are given back as well but not counted, so it can be 0. A refusal writes no audit record, so its `ApiError` has no `decision_id`; `detail` says why, from the decision's audit record ([HTTP API](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/http-api.md#budget-refund)).

### Admin: reloading agents and keys

Both reloads re-read the config file the server was started with and need the `admin` role:

```python
from attenuo import ApiError

try:
    r = admin.agents_reload()  # [[agents]] and [[peps]]
    print(r.agents.added, r.agents.removed, r.peps.count, r.restart_needed, r.warnings)
    k = admin.keys_reload()  # the key files of [issuer]
    print(k.previous_signing_kid, k.signing_kid, k.verifying_kids, k.audit_only_kids, k.warnings)
except ApiError as e:
    print(e.status, e.code, e.detail)  # 422 agents_reload_empties, keys_reload_drops_current, ...
```

`agents_reload(allow_empty=False, allow_mismatch=False)` sends `POST /admin/agents/reload` and returns an `AgentsReload`: for `agents` and `peps` a `ClientListChanges` (`count`, `sha256`, the ids `added`, `removed` and `changed`), then `restart_needed`, `warnings`, `restart_warnings` and `audit_id`. Tokens already issued are not revoked. `keys_reload(allow_drop_current=False, allow_drop_audit_key=False, allow_mismatch=False, withdraw_delegated_keys=False)` sends `POST /admin/keys/reload` and returns a `KeysReload` with key ids only: `signing_kid`, `previous_signing_kid`, `changed`, `verifying_kids` (every key the server trusts for something), `added`, `removed`, `audit_only_kids` (those of `verifying_kids` that verify the audit log only and no token; `None` when no key is or was one), `audit_signing_kid`, `kept_until_restart`, `restart_needed`, `warnings`, `audit_id`, and `max_signatures_per_second` and `previous_max_signatures_per_second`, the limits on signatures (of `[issuer.vault]`, `[issuer.gcp_kms]` or `[issuer.pkcs11]`) now and before when the reload changed them (`None` for no limit; both `None` when it did not). Each flag overrides one refusal and is sent only when true: `allow_empty` for `agents_reload_empties`, `allow_mismatch` for `config_file_mismatch`, `allow_drop_current` for `keys_reload_drops_current`, `allow_drop_audit_key` for `keys_reload_drops_audit_key`. A refusal raises `ApiError` with the server's `code`, and nothing changes. `withdraw_delegated_keys` first ends every [delegated token key](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/http-api.md#withdrawing-the-delegated-token-keys) of the server (no setting turns such keys on yet): `withdrawal` says which (`KeysWithdrawal`: `withdrawn`, `in_force`, `read_failed`, `audit_id`), and `token_signing_kid` names the one that signs now. The withdrawal stands when the reload after it is refused, so that refusal raises nothing: `refused` has its `error` and `detail`. See [Agents reload](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/http-api.md#agents-reload) and [Keys reload](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/http-api.md#keys-reload).

### Admin: pruning the audit log

With `[audit.retention] prune = "manual"` the admin can prune the oldest entries behind a signed anchor. `attenuo audit prune` does all the steps; these calls are the same routes:

```python
plan = admin.audit_prune_plan(before="2026-01-01T00:00:00Z")  # or through=<seq>; reads only
print(plan.from_, plan.through, plan.entries, plan.guards.limited_by)
if plan.through is not None:
    # First export plan.from_..plan.through, check it with verify_export and keep it off the
    # host. Then send its digest, first seq and last entry hash, so the server can check it.
    done = admin.audit_prune(plan.through, archive_sha256=..., from_=plan.from_, through_hash=...)
    print(done.prune_seq, done.anchor.through_seq, done.deleting, done.already)
for a in admin.audit_anchors().anchors:  # newest first
    print(a.through_seq, a.prune_seq, a.state, a.shipped_at)
```

`audit_prune_plan(through=None, before=None)` returns a `PrunePlan`: `from_`, `through` (`None` when nothing can be pruned), `entries`, `checkpoint`, `at`, the `guards` (`PruneGuards`), the newest `anchor`, and `auto` (`AutoPrune`: the keep window, the interval, the cap per run, the archive directory and the last automatic run, `None` unless the server runs with `prune = "auto"`). `audit_prune(through, archive_sha256=None, from_=None, through_hash=None)` returns a `PruneResult`: `prune_seq`, `pruned_through`, the signed `anchor`, `checkpoint_before`, `checkpoint_after`, `deleting`, `shipped` (`PruneShipped`, `None` without `[audit.sink]`) and `already`. Send all three optional members: with `from_` and `through_hash` the server refuses with `prune_archive_mismatch` unless the archive covers what it prunes. `audit_anchors(cursor=None, limit=None)` returns an `AnchorPage` of `AuditAnchor`s. A guard that refuses raises `ApiError` with its code (`prune_not_at_checkpoint`, `prune_too_recent`, `sink_behind`, ...); `prune = "off"` is 409 `prune_disabled`. See [Audit retention](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/http-api.md#audit-retention).

### Capabilities

```python
from attenuo import Capability, Equals, OneOf, PathPrefix, Prefix, Range

Capability("github", "read_file")  # github:read_file
Capability("github", "create_issue", repo=OneOf("acme/api", "acme/web"))
Capability("github", "read_*", repo=Prefix("alice/public-"), ref=Equals("main"))
Capability("fs", "read_file", path=PathPrefix("/workspace"))  # /workspace and below, no ..
Capability("banking", "send_money", amount=Range(0, 2000))  # 0 <= amount <= 2000
Capability("banking", "refund", amount=Range(max=50))  # no lower bound
```

`Range(min, max)` bounds an integer argument, both ends inclusive; leave one out for no bound on that side, but not both. It raises `ValueError` for no bound, `min > max` or a bound that is not an integer. The server reads the argument as Cedar does (`5.0` is `5`), and a fraction or a numeric string is outside every range. A child may narrow a range (`Range(10, 500)` under `Range(0, 2000)`, or `OneOf(100, 200)`), never widen it. A range bounds each call; to bound the total over a run as well, add a `sum` limit (below).

`PathPrefix(path)` is for file paths. It compares by `/` segment, so `PathPrefix("/workspace")` admits `/workspace/a.txt` but not `/workspace-secrets/x`, and the server refuses a value with a `.` or `..` segment, `//`, a backslash, a control character, a percent-encoded `.`, `/` or `\`, a double-encoded escape (`%252e`) or a character that normalises to `.`, `/` or `\` (such as `．` or `／`) instead of normalising it, so `/workspace/../etc/passwd` is denied. `Prefix("/workspace/")` admits that value: it is a plain string comparison, for URL or id prefixes. A trailing `/` on `path` asks for something below it (`PathPrefix("/workspace/")` does not admit `/workspace` itself). The constructor raises `ValueError` for a path the server would refuse; `path_problem(path)` says why. A child may narrow a `PathPrefix` to a deeper one, to values under it, or narrow a `Prefix` to a `PathPrefix` whose path starts with the prefix; never the other way round.

These serialize to the server's `authorization_details` shape, the same JSON `attenuo token exchange --cap` produces. Plain strings (`"github:read_file"`, or comma separated) work anywhere a capability is accepted. A child must constrain every argument its parent constrains, at least as tightly; the server refuses an exchange that widens (`ApiError` with `error == "invalid_scope"`).

#### Run limits on a child token

A capability can carry run limits ([ADR-0010](https://github.com/attenuo-dev/attenuo/blob/main/docs/decisions/0010-run-limits.md)): how many calls, how much in total, how many calls per value and how many different values. Set them with `with_limits` before you exchange:

```python
from attenuo import ArgLimit, Capability

helper = ob.exchange(
    planner,
    "helper",
    [
        # At most one payment, 40 in total, to Emma only.
        Capability("banking", "send_money", recipient="FR00EMMA").with_limits(
            calls=1, sum=("amount", 40), calls_per=("recipient", 1)
        ),
        # Pages from at most two sites: `derive="host"` counts the host of the URL.
        Capability("web", "get_webpage").with_limits(distinct=ArgLimit("url", 2, derive="host")),
    ],
    client_secret=...,  # the helper's [[agents]] secret, as for any exchange
)
```

Argument limits are `(arg, max)` tuples or `ArgLimit`s; `with_limits` also takes a whole `Limits`, and `Capability.typed_limits` reads them back (from a decoded token's hops, too). The server lowers a figure larger than the parent's, fills in a limit the child leaves out, and charges every call to every hop, so a child can spend at most what its parent has left. A call over a limit is `Denied` with `reason == "budget_exhausted"`; one whose argument a limit cannot count (a missing recipient, a URL without a host) is `limit_arg_invalid`. A kind or derivation the SDK does not know raises `ValueError` instead of being dropped.

### Workload identity and `may_act`

An agent can authenticate with a workload-identity JWT instead of a client secret: an RFC 8693 `actor_token` from an `[[actor_trust]]` issuer, such as a SPIFFE JWT-SVID. It works at hop 0 (with the user's ID token or ID-JAG as the subject token) and on every exchange. Each actor token authenticates one request, and the token it obtains never outlives it.

```python
svid = open("/run/spire/svid.jwt").read()  # written by a SPIFFE helper, aud = the server
root = ob.exchange(id_token, "planner", ["github:*"], actor_token=svid)
```

`may_act` limits who may exchange a token next (RFC 8693 §4.4). Pass it when exchanging, or when minting a dev root:

```python
coder = ob.exchange(root, "coder", ["github:read_file"], client_secret=..., may_act=["reviewer"])
root = admin.mint_root_dev(
    "alice", "https://idp.example", "planner", ["github:*"], may_act=["coder"]
)
```

`may_act` is a list of agent ids (a bare string is a `TypeError`); `[]` means nobody may exchange the token. For a root it must be within the `[[root_grants]]` entry's `may_act` when that has one.

### Binding tokens to keys (DPoP)

A token can be bound to a key the agent holds (RFC 9449), so a leaked copy is useless without the key. Give the client a `dpop_key`: a `DpopKey` or a private JWK dict, such as the file `attenuo key gen --dpop` writes. Signing needs `cryptography` (`pip install 'attenuo[dpop]'`).

```python
from attenuo import Client, DpopKey

coder_key = DpopKey.load("coder.jwk")  # or DpopKey.generate(); keep key.private_jwk() to reuse it

# In the planner's process: consent to delegating `root` to the coder's key and agent id.
sign_off = planner_key.sign_off(f"{url}/token", str(root), coder_key.thumbprint, "coder")

# In the coder's process: the new token is bound to coder_key.
with Client(url, dpop_key=coder_key) as ob:
    coder = ob.exchange(
        root, "coder", ["github:read_file"], client_secret=..., subject_token_dpop=sign_off
    )
    ob.call_tool(coder, "github", "read_file", {"repo": "alice/docs"})  # proof attached
```

With a key, every `call_tool`, `list_tools`, `close_session`, `renew`, `authzen_evaluate`, `authzen_evaluate_batch` and `authzen_search_action` sends `Authorization: DPoP <token>` and a fresh proof, and every `exchange` binds the new token. When the parent is bound to another key, its holder's sign-off names the new key and agent and works for that one exchange; a process that holds both keys can pass `subject_dpop_key=planner_key` instead. When the parent is bound to the client's own key, no sign-off is needed. `Token.dpop_jkt` is the thumbprint a token is bound to (`None` for a bearer token), and `AuditEntry.dpop_bound` says whether a decision was made with a proven bound token. A bound token without a proof is `Unauthorized` with `reason == "dpop_required"`, from `call_tool` as from `renew` or `exchange` (see [Errors](#errors)). See [Binding tokens to keys](https://github.com/attenuo-dev/attenuo/blob/main/docs/guides/binding-tokens-to-keys.md).

Server nonces (RFC 9449 §8, `[token] dpop_nonce = "required"`) need no code. `Client`, `AsyncClient`, `AdminClient.mint_root_dev` and `TokenAuth` keep the latest `DPoP-Nonce` header the server sent and put it in each proof. When the server refuses a proof with `use_dpop_nonce`, they retry the request once with a new proof carrying the nonce from that response, on a new connection: the server can close the connection that carried the refusal without saying so (it does when it answers before reading the request body), so `NonceCache.update` shuts that socket down and the pool opens another (`attenuo.dpop.drop_connection`; a response without a socket, such as from a mock transport, is left alone). For your own HTTP code, `DpopKey.proof(method, url, access_token, nonce=...)` adds the claim, and `attenuo.dpop.NonceCache` does the bookkeeping: `update(response)` stores the nonce and returns true when the request should be retried.

### TLS: a private CA and a client certificate

For a server that serves TLS itself (`[server.tls]`) with a certificate from a private CA, give the CA's PEM file as `tls_ca_cert`. For an agent pinned by a TLS client certificate (`tls_client_cert_sha256` on its `[[agents]]` entry), give the certificate and its key as `tls_client_cert` and `tls_client_key`. See [TLS client certificates](https://github.com/attenuo-dev/attenuo/blob/main/docs/guides/identity-providers.md#tls-client-certificates).

```python
from attenuo import Client

with Client(
    "https://attenuo.example.com:8443",
    tls_ca_cert="server-ca.pem",
    tls_client_cert="planner-client.crt",
    tls_client_key="planner-client.key",
) as ob:
    planner = ob.exchange(id_token, "planner", ["github:*"])  # sends client_id, no secret
```

The rules are the same as the CLI's `--tls-*` options:

- `tls_ca_cert` replaces the default roots (httpx's certifi bundle, `SSL_CERT_FILE` and `SSL_CERT_DIR`): only the certificates in the file are trusted. Without it, those default roots stay. Certificate and hostname checks always stay on; there is no option to turn them off. With an `http://` server URL it has no use, and the client warns (`UserWarning`).
- `tls_client_cert` and `tls_client_key` go together, and need an `https://` server URL; otherwise the client raises `ValueError` when it is made. The key must be unencrypted PEM (`PRIVATE KEY`, `EC PRIVATE KEY` or `RSA PRIVATE KEY`) and nothing else.
- A certificate issued by a CA (`tls_client_ca_pem_path` on the `[[agents]]` entry, [TLS client certificates from a CA](https://github.com/attenuo-dev/attenuo/blob/main/docs/guides/identity-providers.md#tls-client-certificates-from-a-ca-spiffe)) works too: put the intermediate CA certificates after the client certificate in the `tls_client_cert` file, at most 4.
- Certificates must be plain `BEGIN CERTIFICATE` blocks. `BEGIN TRUSTED CERTIFICATE` blocks (OpenSSL's format with trust settings) are not read: next to plain blocks they are skipped, and a file of only such blocks is refused. Convert them with `openssl x509 -in in.pem -out out.pem`.
- The certificate goes only to the origin (scheme, host and port) of the server URL. A request to any other origin uses a connection without it. The client follows no redirect, so the certificate cannot follow a `Location` either.
- With a certificate, `exchange` without `client_secret`, `client_assertion` or `actor_token` sends `client_id` (the `client_id` you give, else the actor) and no secret, so the certificate authenticates the agent. With an actor token it sends no `client_id`, since the certificate would then count too.
- The files are read when the client is made. A file that is not a regular file (a FIFO, a directory), is larger than 4 MiB (1 MiB for the certificate and key), is empty, or does not hold what its option needs is a `ValueError` that names the option and the path and never quotes the file. A CA or certificate file that holds a private key is refused. Python's `ssl` loads a certificate and key by path only. On Linux, when memory files are available (`memfd_create`), the client hands it the bytes it checked, so the files are not read again. Otherwise (other systems, or a sandbox that refuses memory files) OpenSSL reads the two client files a second time, after the checks, and the `attenuo.tls` logger says so at debug level.
- `Client` and `AsyncClient` take all three. `AdminClient` and `AsyncAdminClient` take `tls_ca_cert` only: the admin API uses the admin token. The options cannot be used together with `transport`.
- An `https://` proxy (`HTTPS_PROXY=https://...`) is reached with httpx's default trust and without the client certificate: the options apply to the attenuo server's connection, not the proxy's.

The SDK does not read the CLI's `ATTENUO_TLS_*` environment variables; pass the paths yourself.

On Python 3.13 and later the standard library's checks are stricter: a server certificate without an Authority Key Identifier is refused, and a CA-signed server certificate placed in the `tls_ca_cert` file is accepted as a trust anchor. So the same files can behave a little differently on older Python versions.

### Keeping a token alive

`TokenRefresher` (threads) and `AsyncTokenRefresher` (`asyncio`) renew the lease at a third of the lease interval, call your `exchange` function before the token's `exp`, and keep the current token in `.token`:

```python
from attenuo import Client, RefreshError, TokenAuth, TokenRefresher


def new_coder_token():
    # Each exchange needs a fresh subject token: a parent delegates to a given actor once,
    # so re-exchanging the same parent is refused as `replayed`.
    return ob.exchange(planner.fresh_root(), "coder", ["github:read_file"], client_secret=SECRET)


def on_dead(err: RefreshError):
    print("stopping:", err.reason)  # lease_revoked, token_expired, refused, ...


with (
    Client(URL, dpop_key=key) as ob,
    TokenRefresher(ob, new_coder_token(), new_coder_token, on_error=on_dead) as refresher,
):
    auth = TokenAuth(refresher, dpop_key=key)  # reads refresher.token on every request
    ob.call_tool(refresher.token, "github", "read_file", {"repo": "alice/docs"})
```

- **Schedule.** `lease_interval` is the server's `[issuer] lease_interval_seconds`; left out, it is learned from the first renewal, which then happens right away. The token is re-exchanged `margin` seconds before `exp` (default 20% of its lifetime, at least 5 s, at most half the lifetime). `on_change(token)` is called with each replacement.
- **Failures.** Network errors, 5xx, 408 and 429 are retried with jittered exponential backoff (1 s doubling to 30 s). It stops, calls `on_error` once and sets `.error` when the lease is revoked (`RefreshError.reason == "lease_revoked"`, or `lease_lost` when an ancestor lapsed), the server refuses an exchange for good (`refused`: `invalid_scope`, `replayed`, a bad secret), or the token reaches `exp` (`token_expired`). It never loops on a revoked lease. `refresher()` raises the `RefreshError` once it has given up.
- **DPoP.** Renewals go through your client and are signed with its `dpop_key`. A replacement must be bound to the same key as the current token; otherwise it is not adopted and the refresher stops with `key_mismatch`.
- **Logging.** The `attenuo.refresh` logger writes lease ids and reason codes only, never tokens.
- **Testing.** `tick()` runs whatever is due and returns the seconds to wait; the thread is a loop around it, and `clock=` and `rng=` replace the time source and the jitter.

### Approvals

A policy can hold a call until a person approves it (`@obligation("approval")`, see [Writing policies](https://github.com/attenuo-dev/attenuo/blob/main/docs/guides/writing-policies.md)). The proxy then answers JSON-RPC `-32008`, which the SDK raises as `ApprovalRequired`, a `Denied` with `reason == "approval_required"` plus `.approval_id`, `.expires_at` and `.call_hash`. The user grants it with their own sign-in (`POST /approvals/{id}`), or an operator does with `attenuo approval grant` or `AdminClient.grant_approval(id)`. The agent's own token can read the approval but never decide it. The grant is good for one retry of the identical call (same server, tool and arguments) by the same hop, until `expires_at`.

```python
from attenuo import ApprovalNotGranted, ApprovalRequired


def tell_user(err: ApprovalRequired) -> None:
    print(f"Approval needed: {err.approval_id} (expires {err.expires_at})")


try:
    result = ob.call_tool_with_approval(
        token, "github", "delete_repo", {"repo": "alice/site"}, on_approval=tell_user
    )
except ApprovalNotGranted as e:
    print("not approved:", e.state)  # declined, expired, consumed or timeout
```

`approval_id` is `None` when the server could not open an approval; treat that as a plain denial. One case is a run that already holds 32 pending approvals (SR-92): the server keeps no more for one run, so the next gated call is answered `-32008` without an `approval_id`, `call_tool_with_approval` raises it at once without calling `on_approval`, and a PEP that gets AuthZEN diagnostics sees `"too many pending approvals for this run"`. Deciding one of the run's approvals, or letting it lapse, makes room. `authzen_evaluate` says the same: on `approval_required` its `AuthzenDecision` carries `call_hash`, and `approval_id` and `expires_at` when an approval was opened. A route that would have to open an approval past the cap answers HTTP 429 `too_many_pending_approvals`, raised as `ApiError`. After a decline, a server with `[approvals] decline_blocks_retry_seconds` set refuses the same call from the same hop for a while instead of asking the person again. The SDK raises that as `ApprovalDeclined`, a `Denied` with reason `approval_declined`, `.approval_id` (the declined approval) and `.blocked_until`. Do not ask again before `blocked_until`. `call_tool_with_approval` raises it at once, without calling `on_approval`. `authzen_evaluate` gives the same as `approval_id` and `blocked_until` on its `AuthzenDecision`. Like `-32003`, a `-32008` counts only when the `X-Attenuo-Decision-Id` header names its `data.decision_id`; otherwise it is an upstream's own `RpcError`.

A granted `Approval` carries `approval_token`, a JWT signed with the server's issuer key (`typ: attenuo-approval+jwt`) and bound to the run, the hop's lease, the call hash and, for a bound agent, its DPoP key (`cnf.jkt`) or TLS client certificate (`cnf.x5t#S256`). `call_tool_with_approval` retries with it in `params._meta["dev.attenuo/approval"]`; a token the server refuses is a `Denied` with reason `approval_invalid`. An external enforcement point can check a token offline against the JWKS:

```python
from attenuo import call_hash, verify_approval_token

claims = verify_approval_token(
    token_from_agent,
    ob.jwks(),
    chain_id=run_id,
    lease=hop_lease,
    call_hash=call_hash("github", "delete_repo", {"repo": "alice/site"}),
    jkt=None,  # the hop's cnf.jkt, or None for a bearer hop
    # or x5t_s256=...: the cnf.x5t#S256 of a certificate-bound hop (not with jkt)
)
print(claims.approval_id, claims.by, claims.expires_at)
```

It raises `VerificationError` on a bad signature, `typ`, expiry or binding. It proves the grant was made; only the server knows whether it has been used (needs the `verify` extra).

The user decides with their own sign-in. A front end that holds the user's OIDC ID token (from the same `[[idps]]` issuer and client id the run started with) calls:

```python
approval = ob.grant_approval(approval_id, user_id_token)  # or decline_approval
print(
    approval.state, approval.approver
)  # granted, {"subject": "alice", "method": "id_token", "by": "user"}
```

The ID token goes as `Authorization: Bearer`, never with DPoP and never the client's own token: the server refuses a delegation token there (403 `agent_token_refused`), another user's token (403 `wrong_user`) and an ID token used before (400 `invalid_grant`, `description == "replayed"`); a decided or expired approval is 409. Each is an `ApiError` (`Unauthorized` for a 401, such as an expired ID token).

### AuthZEN batches and discovery

`authzen_evaluate_batch` sends several calls in one `POST /access/v1/evaluations`. Each is decided, charged and audited like `authzen_evaluate`, and the answer has one `AuthzenDecision` per call, in order:

```python
from attenuo import AuthzenEvaluation

decisions = ob.authzen_evaluate_batch(
    token,
    [
        AuthzenEvaluation("github", "read_file", {"repo": "alice/docs"}),
        ("github", "create_issue", {"repo": "alice/docs"}),  # a tuple works too
    ],
    semantic="deny_on_first_deny",
)
for d in decisions:
    print(bool(d), d.reason, d.decision_id, d.error)
```

`semantic` is AuthZEN's `evaluations_semantic`: `execute_all` (the default), `deny_on_first_deny` or `permit_on_first_permit`. A batch that stops early answers only the calls it decided, so the list can be shorter than the request. A call the server could not decide is a deny with `error`, an `AuthzenEntryError(status, code, message)`. An empty batch raises `ValueError` before anything is sent (the server would answer it as a single evaluation), and more calls than `[authzen] max_batch` (default 64) is `ApiError` 400 `batch_too_large`.

`authzen_configuration()` reads `GET /.well-known/authzen-configuration` without a credential and returns `AuthzenConfiguration(policy_decision_point, access_evaluation_endpoint, access_evaluations_endpoint, raw, search_action_endpoint)`; `search_action_endpoint` is `""` when the server does not publish action search.

### AuthZEN action search

`authzen_search_action` asks which tools of one MCP server the token may call with these arguments (`POST /access/v1/search/action`, AuthZEN section 8.6). The candidates are the tools the server's `[policy] catalog` lists for `server` that the token's capabilities name, and a result is one an evaluation with the same token and arguments would allow now. A search is not a decision: it writes one `search` audit record, charges no run limit and takes no approval, so an approval-gated tool is never a result. Calling the tool, or `authzen_evaluate`, still decides it.

```python
args = {"repo": "alice/docs"}
page = ob.authzen_search_action(token, "github", args, limit=16)
for action in page.actions:
    print(action.server, action.name)
if page.next_token is not None:
    page = ob.authzen_search_action(token, "github", args, page_token=page.next_token)

# Or every result, following the pages:
names = [a.name for a in ob.authzen_search_action_iter(token, "github", args)]
```

`limit` is how many catalogued tools one page evaluates; the server clamps it to `[authzen] max_batch` (default 64). So a page can hold fewer results than `limit`, even none, while `next_token` is set; `next_token` is `None` after the last page. Send it back as `page_token` with the same `token`, `server` and arguments (`limit` may change): the server binds a page token to the chain, server and arguments it was issued for. `server` names the MCP server, not one tool: `"github/read_file"` is `ApiError` 400 `invalid_search_resource`, and a token the server did not issue, or one sent with another token, server or arguments, is 400 `invalid_cursor`. Authentication, DPoP proofs (for the search URL), retries and errors are as for `authzen_evaluate`.

### Streaming a call

A long tool can stream its answer: the upstream sends progress notifications on an SSE stream before the result. `call_tool` waits for the whole body. `call_tool_stream` (same arguments, plus `max_event_bytes` and `deadline`) yields each JSON-RPC message as it arrives:

```python
from attenuo import Denied

try:
    for event in ob.call_tool_stream(coder, "github", "read_file", {"repo": "alice/docs"}):
        if event.result is not None:  # the last event
            print(event.result.text, event.result.decision_id)
        elif event.method == "notifications/progress":
            print("progress:", event.message["params"].get("progress"))
except Denied as d:
    print("denied or cut:", d.reason, d.decision_id)
```

`AsyncClient.call_tool_stream` is the same as an async iterator (`async for`, no `await`). It is a separate method, not a `stream=True` flag on `call_tool`, because it returns something else: an iterator of `StreamEvent`, not a `ToolResult`. That keeps both return types exact for type checkers, and `call_tool` behaves as before.

- **Events.** Each `StreamEvent` has `message` (the JSON-RPC message as sent), `method` (for a notification or a server request, else `None`), `last_event_id` (the SSE id at that point, what a client would send as `Last-Event-ID` to resume) and `decision_id` (the proxy's `X-Attenuo-Decision-Id`). The final event carries `result`, the same `ToolResult` that `call_tool` returns, and `is_final` is true. Nothing is yielded after it.
- **Errors.** A denial raises `Denied` (or `ApprovalRequired`) before anything is yielded, as `call_tool` does. When the proxy cuts a stream because the lease was revoked or expired, or the token expired (it re-checks every `[proxy] stream_recheck_seconds`, default 2), its last event is a JSON-RPC `-32001` error with `id: null`. That raises `Denied` with `reason` (`lease_revoked`, `lease_expired`, `lease_unknown`, `token_expired`, ...) and `decision_id`, the id of the proxy's `stream.end` audit record. So code that catches `Denied` around `call_tool` also handles a revocation in the middle of a stream. The `X-Attenuo-Decision-Id` header is sent before the cut, so it cannot vouch for this id as it does for a `-32003`. A `-32001` with `id: null` counts as a cut only when `data.reason` is one the proxy sends and `data.decision_id` is absent or a UUID; anything else of that shape raises `RpcError` with code `-32001`, a belt-and-braces check, since the proxy itself rewrites any upstream message of that shape to `-32005` (`upstream_stream_end_shape`). Any other JSON-RPC error raises what `call_tool` raises. A stream that ends without the response raises `AttenuoError`.
- **Plain answers.** When the proxy answers with a JSON body instead of SSE (most upstreams do), you get one final event.
- **Limits.** An SSE event, or a plain body, over `max_event_bytes` raises `AttenuoError`. The default is 16 MiB (`DEFAULT_MAX_EVENT_BYTES`), the same as the proxy's `[proxy] max_upstream_body_bytes` default. The client's `timeout` applies to each read, so a stream that is quiet for longer fails. Keep-alive comments restart that timer, so pass `deadline=` (seconds, from the request's start, default none) to bound the whole call: once it has passed, the next read raises `TransportTimeout` naming the deadline and closes the response. Leaving the loop early closes the connection once the iterator is closed or garbage collected.
- **Wire.** It sends the same `POST` as `call_tool`: `Accept: application/json, text/event-stream`, the session id, the approval token in `_meta`, and a DPoP proof (with one retry on `use_dpop_nonce`) when the client has a key. Only the response handling differs. SSE parsing follows the WHATWG rules: `data:` lines are joined, a blank line ends an event, and comments, `event:` and `retry:` are ignored. A final event with no blank line after it is dropped, as the proxy also drops it.

### Errors

All SDK errors derive from `AttenuoError`, transport failures included.

| Exception | When |
| --- | --- |
| `Denied` (`.reason`, `.stable_code`, `.decision_id`, `.data`, `.limit`, `.usage`, `.untrusted_args`, `.untrusted_args_left_out`, `.index_incomplete`) | The proxy said no (JSON-RPC `-32003` with the `X-Attenuo-Decision-Id` header naming `data.decision_id`; an upstream's own `-32003` without that proof is an `RpcError`). Also raised by `call_tool_stream` when the proxy cuts a stream for a lease or token reason ([Streaming a call](#streaming-a-call)). Branch on `reason`: `capability_denied`, `policy_deny`, `budget_exhausted`, `lease_revoked`, `lease_expired`, ... See the [integration guide](https://github.com/attenuo-dev/attenuo/blob/main/docs/guides/integrating-mcp-clients.md#handling-denied-responses). `data` is the error's whole `data` object; what the server adds to it is typed too (below). |
| `ApprovalRequired` (`.approval_id`, `.expires_at`, `.call_hash`) | A `Denied` for JSON-RPC `-32008`: a policy holds the call until it is approved. See [Approvals](#approvals). |
| `ApprovalDeclined` (`.approval_id`, `.blocked_until`) | A `Denied` with reason `approval_declined`: the same call was declined a short time ago, and the server (`[approvals] decline_blocks_retry_seconds`) opens no new approval until `blocked_until`. See [Approvals](#approvals). |
| `ApprovalNotGranted` (`.approval_id`, `.state`) | Waiting for an approval ended without a grant: `declined`, `expired`, `consumed` or `timeout`. |
| `Unauthorized` (`.reason`, `.decision_id`, `.data`) | HTTP 401 or JSON-RPC `-32001`: missing, bad or expired bearer, a DPoP failure, or (from the proxy) a lease that is no longer live. A subclass of `ApiError`. Branch on `reason` (below). |
| `Unavailable` (`.reason`, `.retry_after`, `.data`) | HTTP 503 from the server itself (REST `temporarily_unavailable`, or the proxy's JSON-RPC `-32006`): `overloaded`, `request_timeout`, `session_registry_full`, ... A subclass of `ApiError`, not a denial. See [Load refusals](#load-refusals). |
| `RateLimited` (`.reason`, `.retry_after`, `.data`) | HTTP 429 (REST `rate_limited`, or the proxy's JSON-RPC `-32007`): `rate_limited`, `too_many_streams` or `too_many_sessions`. A subclass of `ApiError`, not a denial. See [Load refusals](#load-refusals). |
| `ApiError` (`.status`, `.code`, `.error`, `.detail`, `.decision_id`) | Any other non-success from the server: `invalid_scope`, `invalid_grant`, 404, 408 `request_timeout`, 422. Branch on `code`, the server's stable code (`audience_mismatch`, `replayed`, `invalid_cursor`, ...; every code is listed under [Errors](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/http-api.md#errors)), not on `detail`, which is text for people. `error` is the broader OAuth-style error and `description` the deprecated `error_description`. Every subclass has `code` too, and `stable_code`, the same string. `decision_id` names the audit record of a refused exchange or renewal. |
| `ApiError` `redirect_not_followed` | The server URL answered a 3xx. No client follows a redirect, since a `307` or `308` would send the body (a client secret or assertion, a subject token) again to wherever `Location` names (SR-112). `status` is the 3xx and the message names the request and the `Location`: set the server URL to the final one. |
| `TransportError` | No answer: the connection was refused or dropped, a timeout ran out, TLS or a proxy failed. `__cause__` is the `httpx` error. |
| `TransportTimeout` | A `TransportError` because a timeout ran out: the client's `timeout` (`__cause__` is the `httpx.TimeoutException`) or a streamed call's `deadline`. Also an `httpx.TimeoutException`. |
| `RpcError` (`.code`, `.stable_code`, `.message`, `.data`) | A JSON-RPC error that is not a denial (unknown upstream, upstream down). `code` is the JSON-RPC number (`-32004`, `-32005`, ...); `stable_code` is the server's stable code (below). |
| `RefreshError` (`.reason`) | A `TokenRefresher` gave up: `lease_revoked`, `lease_lost`, `token_expired`, `refused`, `key_mismatch`. |
| `VerificationError` | `inspect(verify=True)` failed: the one error for every token it refuses. |

**`Unauthorized.reason`** is the server's stable code, the same for `call_tool` and the REST routes: `missing_token`, `invalid_token`, `token_expired`, `dpop_required`, `invalid_dpop_proof`, `use_dpop_nonce` (the clients already retry this one once with the server's nonce), and from the proxy also `lease_revoked`, `lease_expired`, `lease_unknown` and `chain_not_issued` (the lease is live, for another chain). A lease refusal of a request the proxy decides nothing for (`initialize`, `tools/list`, ...) is recorded in the audit log, and `decision_id` names the record. `error` keeps its old value: `"unauthorized"` for every proxy 401, and the REST body's `error` (`unauthorized`, `dpop_required`, ...) otherwise.

```python
from attenuo import Denied, TransportError, Unauthorized

try:
    ob.call_tool(token, "github", "read_file", {"repo": "alice/docs"})
except Unauthorized as e:
    if e.reason in ("lease_revoked", "lease_unknown", "chain_not_issued"):
        stop(e.decision_id)  # this token will not work again: do not retry
    elif e.reason == "lease_expired":
        ob.renew(token)  # the lease stopped renewing: renew once, then retry once
    else:
        raise
except Denied as d:
    if d.reason == "budget_exhausted" and d.limit is not None:
        print(f"limit {d.limit.kind} of hop {d.limit.hop}: used {d.limit.used} of {d.limit.max}")
    raise
except TransportError as e:
    print("server unreachable:", e.__cause__)
```

**Branching on the stable code.** Every error the server answers with names a stable code, listed under [Errors](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/http-api.md#errors). On an `ApiError` (and its subclasses) it is `code`. On an `RpcError`, `code` is the JSON-RPC number, so the stable code is `stable_code`: the proxy's `data["code"]`, or `data["reason"]` for a server older than `code`, else `None`. `Denied` carries it as `stable_code` too (the same string as `reason`), and `ApiError.stable_code` is `code`, so `stable_code` reads the same on all three. An error the proxy relays from the upstream keeps the upstream's `data`, so its `stable_code` is what the upstream sent there, usually `None`.

```python
from attenuo import ApiError, RpcError

try:
    ob.call_tool(token, "github", "read_file", {"repo": "alice/docs"})
except ApiError as e:
    if e.code == "token_expired":  # an Unauthorized; e.stable_code is the same string
        token = new_token()
    else:
        raise
except RpcError as e:
    if e.stable_code == "unknown_server":  # e.code is the JSON-RPC number, -32004
        raise RuntimeError("no [[upstreams]] entry named github") from e
    if e.stable_code == "upstream_timeout":  # the upstream may have acted: do not resend blindly
        report(e)
    raise
```

**What a denial carries.** `Denied.limit` is the run limit a `budget_exhausted` call would take past its `max`, as a `BudgetLimit` (the same type a dry run's `limit` is, so it can be stated back to `policy_evaluate`); `None` otherwise. `Denied.usage` is set for a tool the catalog marks destructive or gives an `outbound` input: a `RunUsage(calls, amount, destination_seen, user_window)`, the run's usage before this call as the policy saw it, with `user_window` a `UserWindow(hour, day)` of `WindowUsage(calls, amount)` when a policy reads per-user windows and a figure is not zero. `Denied.untrusted_args` lists the arguments that copy an untrusted result of the run as `UntrustedArg(arg, kind, seq)`, empty when the server sent none; `Denied.untrusted_args_left_out` is how many more do, and `Denied.index_incomplete` is `True` when the run has read more than the server indexed, so an argument that is not named may still copy it. `ApprovalRequired` carries the same members next to its approval fields. The shapes are in the [HTTP API reference](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/http-api.md#mcp-proxy).

**Decision ids are proven.** A `decision_id` on `Unauthorized` or `ApiError` is taken from the body only when the `X-Attenuo-Decision-Id` header names it, as for `Denied`: the proxy never forwards that header from an upstream, so an upstream's answer cannot pass off an id.

**Transport failures.** `TransportError` is also an `httpx.TransportError`, so `except httpx.TransportError` (or `httpx.RequestError`, `httpx.HTTPError`) keeps catching it; a handler for one `httpx` subclass, such as `httpx.ConnectError`, should test `isinstance(e.__cause__, httpx.ConnectError)` now. A failure while a streamed answer is read is one too. A timeout is the subclass `TransportTimeout` (also an `httpx.TimeoutException`), so a retry policy can tell a slow server from an unreachable one. `TokenAuth` runs inside your own `httpx` client, whose errors stay plain `httpx` errors.

A denied `tools/call` is a decision, not a glitch: do not retry it blindly. A `lease_expired` denial is the one case where `renew()` then one retry makes sense; `lease_revoked` means stop.

#### Load refusals

A server with [`[limits]`](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/config.md#limits) can refuse a request because it is busy or because the caller is over a rate limit. These are not authorization decisions: `Unavailable` and `RateLimited` are `ApiError`s, never `Denied` or `Unauthorized`, so `except Denied` and `except Unauthorized` do not catch them. Both carry `reason` (the server's code), `retry_after` (the `Retry-After` header in whole seconds, `None` when it is missing or not a number), `status` and, for a proxy answer, the JSON-RPC `data`.

| `reason` | Error | Ran on the server? | Retried by `max_retries` |
| --- | --- | --- | --- |
| `overloaded` | `Unavailable` (503) | No: refused before any decision, audit record or upstream call. Safe to retry after `retry_after`. | Yes |
| `rate_limited` | `RateLimited` (429) | No: `POST /token` per agent or address, `/mcp/{server}` and AuthZEN action search per run, refused before the work. Safe to retry after `retry_after` (the end of the caller's minute). | Yes |
| `too_many_streams` | `RateLimited` (429) | No: the user's grant has `[proxy] max_streams_per_principal` response streams open. Safe to send again once one of them has ended. | No |
| `request_timeout` | `Unavailable` (503) | Maybe: the handler may have issued a token or written a decision. | No |
| `too_many_sessions`, `session_registry_full` | `RateLimited` (429), `Unavailable` (503) | The upstream answered `initialize`; the proxy then closed that session. | No |
| `jwks_unavailable`, `dpop_replay_cache_full`, `dpop_liveness_stale` | `Unavailable` (503) | No decision was made. | No |

A body that does not arrive within `request_body_timeout_seconds` is a plain `ApiError` (408 `request_timeout`). On `/mcp/{server}`, a `-32006` or `-32007` counts as the proxy's own only when the answer carries `Retry-After`, which the proxy sets on its refusals and never relays from an upstream; an upstream's error of that shape stays an `RpcError`.

The clients do not retry by default. `Client(..., max_retries=N)` (and `AsyncClient`) retries `overloaded` and `rate_limited` up to `N` times (at most 10), waiting each answer's `Retry-After` (1 s without one), up to 20 % longer so that clients refused together do not come back together. A `Retry-After` over `max_retry_delay` (seconds, default 10, at most 300) is not waited out: the error is raised at once, so the retries of one call wait at most `max_retries * max_retry_delay` in all. Each retry is a new request with new DPoP proofs. `call_tool_stream` retries only before the stream starts, and never past its `deadline`. When the retries run out, the last refusal is raised. Nothing else is retried. `AdminClient` raises the same errors and does not retry.

An exchange with a `client_assertion` sends the same assertion on each retry, as it does on the `use_dpop_nonce` retry: the server leaves an assertion unused when it answers `429 rate_limited`, `503 overloaded` or `use_dpop_nonce`. Treat it as spent after any other answer. The server refuses an expired assertion, so a retry whose wait would reach the assertion's `exp` is not made: the client raises the `RateLimited` (or `Unavailable`) at once. Then mint a new assertion after `retry_after` and call again, or mint the assertion with a `lifetime` that covers the waits, at most the server's `[token] client_assertion_max_lifetime_seconds` (300 by default; `client_assertion()` makes 60 s ones).

```python
from attenuo import Client, Denied, RateLimited, Unavailable

ob = Client("http://127.0.0.1:8080", max_retries=3, max_retry_delay=30)
try:
    ob.call_tool(token, "github", "read_file", {"repo": "alice/docs"})
except (Unavailable, RateLimited) as e:
    print(f"server refused ({e.reason}); try again in {e.retry_after or 1} s")
except Denied as d:
    print("denied:", d.reason)  # a decision: do not retry it
```

## MCP clients

`attenuo.mcp` produces the URL and headers an MCP client needs; see [`examples/python-agent/mcp_client_example.py`](https://github.com/attenuo-dev/attenuo/blob/main/examples/python-agent/mcp_client_example.py) for the official `mcp` package.

```python
from attenuo import mcp_headers, mcp_url

url = mcp_url("http://127.0.0.1:8080", "github")  # http://127.0.0.1:8080/mcp/github
headers = mcp_headers(coder)  # {"Authorization": "Bearer ..."}
```

The MCP helpers (`mcp_url`, `mcp_headers`, `TokenAuth`) are importable from the package root, like the TypeScript SDK's `mcpUrl`, `mcpHeaders` and `mcpFetch`; `from attenuo.mcp import mcp_url` still works.

`TokenAuth(provider)` is an `httpx.Auth` that reads the current token on each request, for tokens that get replaced (a [`TokenRefresher`](#keeping-a-token-alive) is a provider). `TokenAuth(provider, dpop_key=key)` also adds a DPoP proof per request, which a bound token needs; static headers cannot carry one.

### Finding the resource of an endpoint

A token bound to one MCP endpoint (RFC 8707) is refused at every other one. The value to bind it to is the `resource` of the endpoint's Protected Resource Metadata (RFC 9728), and attenuo's `401` on `/mcp/<server>` names that document in its `WWW-Authenticate` challenge (`resource_metadata`). `discover_resource` reads the challenge, fetches the document, checks it, and returns the value; you pass it to `exchange` yourself:

```python
resource = ob.discover_resource("github")  # https://attenuo.example.com/mcp/github
coder = ob.exchange(root, "coder", ["github:read_file"], client_secret="...", resource=resource)
```

Called with the `401` your MCP client got, it uses the URL the challenge names. Without one, or when no `Bearer` or `DPoP` challenge names a URL, it uses the endpoint's well-known URL, `/.well-known/oauth-protected-resource` followed by the endpoint's path. The client method takes an upstream name or an endpoint URL on the client's own server; an endpoint on another origin is refused (`cross_origin_endpoint`) unless you pass `allow_other_server=True`. The free functions take any endpoint URL and an `httpx` client of your own, whose transport (its TLS settings, proxies and mounts) is used:

```python
import httpx
from attenuo import ResourceDiscoveryError, discover_resource

# URL is the endpoint, for example "https://attenuo.example.com/mcp/github".
with httpx.Client() as http:
    answer = http.post(URL, json={})  # no token: a 401 that names the metadata
    try:
        resource = discover_resource(URL, answer, client=http)
    except ResourceDiscoveryError as e:
        print("not used:", e.reason)
```

Everything from the network is treated as untrusted:

- The challenge is parsed as RFC 9110 says: several challenges in one field or in several, quoted strings with escapes, `Bearer` and `DPoP` in any letter case. A malformed field (`malformed_challenge`), or two challenges that name different documents (`conflicting_metadata`), is an error. `parse_challenges(values)` gives the parsed `Challenge`s.
- The metadata URL must be on the endpoint's origin, the same scheme, host and port (`cross_origin_metadata`). It must be `https://`, or `http://` to a loopback host when that is the endpoint's own origin (`insecure_metadata_url`). Loopback means `localhost`, `127.x.y.z` and `::1` as written; a host written another way, such as `127.1`, `0x7f000001` or `2130706433`, is refused (`invalid_endpoint` or `invalid_metadata_url`). `allow_http=True` and `allow_other_origin=True` lift one rule each. With `allow_other_origin=True` the endpoint's challenge chooses the host: any `https://` host, internal names included, so use it only for an endpoint you trust. `metadata_url(endpoint, www_authenticate)` gives the URL without fetching it.
- Only `Accept` and `Accept-Encoding: identity` are sent. No header, cookie, query parameter or auth of the client is sent, and a `Set-Cookie` in the answer does not reach the client's cookie jar.
- No redirect is followed (`metadata_redirect`). A compressed body (any `Content-Encoding` but `identity`) is refused (`metadata_encoded`), so the limit is on the bytes that arrive: at most `max_bytes` (64 KiB by default, `metadata_too_large`). The whole request, the answer's body included, takes at most `timeout` seconds (10 by default); a failure or a timeout is `metadata_unreachable`. The sync function waits on a thread of its own for that, so a server that sends one byte at a time cannot hold the caller longer.
- The answer must be `200` (`metadata_status`) with a JSON object (`metadata_not_json`) whose members appear once and whose `resource` is a string (`metadata_invalid`) equal to the endpoint byte for byte (`metadata_resource_mismatch`, RFC 9728 §3.3). Nothing else in it is used.

Each refusal is a `ResourceDiscoveryError` with one of these `reason`s. The SDK never calls the helper on its own and never mints or replaces a token because of a `401`: when to ask for a new token is the caller's choice. `AsyncClient.discover_resource` and `discover_resource_async` are the `asyncio` forms. A server with `[token] resource_indicators = "off"`, or without OAuth discovery, serves no metadata (`metadata_status`) or refuses `resource` at `/token` (`invalid_target` / `resource_unavailable`): exchange without it there.

## Verifying

```python
tok = ob.inspect(jwt, verify=True, issuer="http://127.0.0.1:8080", audience="attenuo")
```

Local verification checks the signature against the server's JWKS and the claims listed above. It does not check the detached `ou_sig` over the user block; the server does that on every request. Without `issuer`/`audience` pins it proves "signed by this server's key and unexpired", as the CLI's `token inspect --verify` does.

## Verifying an audit export offline

```python
from attenuo import Client, verify_export

with Client("http://127.0.0.1:8080") as ob:
    keys = ob.audit_keys()  # GET /.well-known/attenuo-audit-keys.json
report = verify_export("audit.jsonl", checkpoint_public_keys=keys)  # from `attenuo audit export`
if not report.ok:
    print(report.first_bad_seq, report.bad_checkpoints, report.truncated, report.unsigned_tail)
```

`Client.audit_keys()` (and `AsyncClient.audit_keys()`) returns `/.well-known/attenuo-audit-keys.json`, the [keys of the audit log](https://github.com/attenuo-dev/attenuo/blob/main/docs/reference/http-api.md#keys-of-the-audit-log): `keys` holds the key that signs the log now and the retired ones, also those of `[issuer] previous_audit_key_paths`, which the JWKS does not have and which verify no token. `authorities` verify no checkpoint. A server from before the document answers `404`, and only then does the call return the server's JWKS; any other answer that is not the document raises, also one in which an object has a member twice. For a tenant's chain, make the client with the tenant's URL (`https://host/t/acme`). The platform chain's keys are at `GET /admin/platform/audit/keys`. This is not in version 0.6.0 of the package; with that version, save the document and pass it as `checkpoint_public_keys`.

Keys fetched from the server, as here, only show that the export is consistent with the keys the server publishes: someone who holds the host and its key can sign a rewritten log and publish the same key. For a stronger check pass keys you saved yourself (the document saved with the export, its `kid`s noted where the server cannot change them), and cross-check against the checkpoints shipped off the host.

The audit helpers (`verify_export`, `verify_exports`, `cross_check`, `parse_shipped`, `parse_shipped_anchors`, `entry_hash`, `ExportError`, the report types, `SHIPPED_FORMAT`, `SHIPPED_ANCHOR_FORMAT`, `EXPORT_FORMAT`, `EXPORT_FORMAT_V3`, `EXPORT_FORMAT_V4`, `ENTRY_HASH_VERSION`, `ENTRY_HASH_SEALED_VERSION` and `GENESIS_HASH`), the DPoP helpers (`NonceCache`, `access_token_hash`, `jwk_thumbprint`, `is_use_dpop_nonce`, `NONCE_HEADER`, `USE_DPOP_NONCE`, `PROOF_TYPE`) and `capabilities_to_json` are importable from `attenuo` itself, as in the TypeScript SDK; `from attenuo.audit import verify_export` is the same function.

`verify_export(path_or_lines, *, checkpoint_public_keys, allow_unsigned_tail=False, allow_empty=False, tenant=None, platform=False, source_public_keys=None, imported_through=None)` takes a path (`str` or `PathLike`; a `str` is always a path) or an iterable of lines, in JSON Lines or the `--format json` form. `checkpoint_public_keys` is a JWK Set (such as `Client.audit_keys()` returns) or a `{kid: public key}` map (raw 32 bytes or base64url). It re-checks the SHA-256 hash chain over RFC 8785 canonical JSON of `["attenuo-audit-entry-v2", seq, prev_hash, record]`, the range the header declares and the Ed25519 checkpoint signatures, with the same strictness as `attenuo audit verify --file`: a short file, entries outside the range, entries after the last valid checkpoint (unless `allow_unsigned_tail=True`) and a file with no entry (unless `allow_empty=True`) all fail. The `ExportReport` has `ok`, `first_bad_seq`, `bad_checkpoints`, `last_signed_seq`, `unsigned_tail`, `truncated`, `outside_range`, `empty_rejected` and the rest of the Rust report. An export taken after a prune starts at the first retained entry and its header carries the prune's signed `anchor`: `verify_export` checks the anchor's signature (context `attenuo-audit-anchor-v1`), that the file starts right after it, and the prune record when the file holds it, then walks from the anchor and reports `from_anchor=True` and `pruned_through`. An anchor that fails is in `bad_anchors` (with the Rust reasons) and fails the file. A file that is not a verifiable export (no header, wrong format, a filtered export, not JSON, a malformed `anchor`) raises `attenuo.ExportError`. It needs the `verify` extra (`cryptography`) for the signatures and depends on the pinned `rfc8785`. It hashes each record as it appears in the file and does not check the names and types of the members of a record in the clear, which the Rust check does. It refuses duplicate object members, as the Rust check does. A filtered export (`audit_export(kind=..., chain_id=..., tool=..., decision=...)`, any of them) cannot be verified: its chain has gaps, so verify the unfiltered one, then filter. `AuditEntry` has `kind` and `chain_id`.

### Several files: archives and the retained export

After `attenuo audit prune`, the log is the archives of the prunes plus what the server still holds. `verify_exports` checks them as one log, oldest first, like `attenuo audit verify --file a --file b`:

```python
from attenuo import verify_exports

report = verify_exports(["archive-1.jsonl", "retained.jsonl"], checkpoint_public_keys=keys)
assert report.ok, (report.files, report.links)
```

Each file is verified with `verify_export` (`allow_unsigned_tail` applies to the last file only, `allow_empty` to each), then each pair of neighbours must link: both hold entries, the seqs are contiguous, the later file's first `prev_hash` is the earlier file's last entry hash, the earlier file has a checkpoint at its last seq that names that hash, and an anchor in the later file's header, if present, names the earlier file's end (the hash link is what binds the files). `ExportsReport.files` holds each file's `ExportReport`, so a changed entry is reported at its seq in that file; `links` holds a `LinkProblem` for each pair that does not link, with the Rust reason, and for each file that holds a [sealed record](#sealed-entries) a second time. `from_genesis`, `from_anchor` and `pruned_through` say where the set starts: from genesis, or right after a prune whose archives are not among the files. Neither flag is set when the first file starts at a later seq without an anchor: the entries before it are not covered, though `ok` can still be true. An empty list, or one path or string on its own, raises `ExportError`.

### The chain of a tenant, and the platform chain

With tenancy on, each tenant has an audit chain of its own, and so has the platform. Their exports have a header of format `attenuo-audit-export-v3`, with a `chain` member that names the chain and its form. This is not in version 0.6.0 of the package. No released server writes these chains: multi-tenancy is experimental, off unless configured, on main and not in a release yet.

Say which chain you expect. Without `tenant` or `platform` the file must be of the default chain, and a file whose header names another chain raises `ExportError`:

```python
from attenuo import verify_export

report = verify_export("acme.jsonl", checkpoint_public_keys=acme_keys, tenant="acme")
assert report.ok, report
platform = verify_export("platform.jsonl", checkpoint_public_keys=platform_keys, platform=True)
assert platform.ok, platform
```

The records and the signatures of such a chain name its tenant (checkpoints and anchors of version 2, contexts `attenuo-checkpoint-v2` and `attenuo-audit-anchor-v2`), so a checkpoint of one tenant never counts for another. `report.chain` is an `ExportChain` with `tenant`, `genesis_version`, `base_seq`, `v2_from_seq` and `form_signed`; it is `None` for the default chain. Nothing signs the header. `form_signed` is true only when the signatures in the file prove the form. The file verified and, for a chain started on the server, it starts at the chain's genesis and holds a checkpoint. For an imported chain it needs two proofs. A checkpoint of the tenant's own keys at or past `v2_from_seq` shows where the import ended. The start of the file shows `base_seq`: it is at seq 1 with `base_seq` 0, or right after an anchor of the source store through `base_seq`. An archive or a window that lacks a proof still verifies, with `form_signed` false: the form is then only what the header states.

A chain imported from another store starts with a section which that store signed, in version 1, and goes on with the tenant's own rows, in version 2. Give the source store's keys apart from the tenant's, and the last seq that was imported:

```python
report = verify_export(
    "acme.jsonl",
    checkpoint_public_keys=acme_keys,
    tenant="acme",
    source_public_keys=source_keys,
    imported_through=6120,
)
```

Take `imported_through` from your own record of the import, never from the file. The source's keys vouch for the imported section only, and the tenant's own keys for the rows after it only. The first of the tenant's own rows must be its `tenant.import` record, under a checkpoint of the tenant's own keys. A header that ends the import at another seq raises `ExportError`. So does a header with a `base_seq` that the file contradicts: the file holds a row at or below `base_seq`, or its header's anchor is in the imported section at another seq than `base_seq`. A window that holds no such row and no such anchor is read as the header states, and `form_signed` is false.

`verify_exports` takes the same options, and its files must name one chain in one form. When every file verifies and all link, they prove the form together: `form_signed` is then true for each file if the first one proves where the chain starts and one of them holds the checkpoint. `cross_check` takes the default chain only: it raises `ExportError` for a v3 export and reports a checkpoint or an anchor that names a tenant. Records are plain mappings, so the newer members are read as any other: `tenant`, `tenancy` in the records of `TENANCY_ENABLE_TOOL`, and `access` in the records of a platform operator's access to a tenant.

### Sealed entries

A log can hold sealed entries: the `record` of such an entry is an envelope (it has a member `sealed`) that holds what the record says as ciphertext, with its time, kind, decision, reason, chain id and leases in the clear. No released server writes them yet. `verify_export` checks them without the key: the form of the envelope, the entry hash (over `["attenuo-audit-entry-v3", seq, prev_hash, record]`, which `entry_hash` picks by itself), the links and the checkpoints. The report's `sealed_entries` says how many of the entries that hold together are sealed. What is sealed in them is not checked, because that needs the key.

A log is sealed from the record that its encryption was turned on (`encryption.enable`). After it, after the record of a key taken into use, and after a sealed entry, a clear entry fails at its seq (`first_bad_seq`) unless it is one of the few that say nothing of a call: the record of an encryption key taken into use, the three records that the keys could not be reached, were withdrawn or can be used again (`encryption.key_unreachable`, `encryption.key_withdrawn`, `encryption.key_restored`), the record that they were wrapped again under a newer version of the customer's key (`encryption.rewrap`), and a denial or an operator's lease revocation recorded while the key could not be used. A second `encryption.enable` fails too. The three records about an outage and `encryption.rewrap` name a key and do not vouch for it: they do not begin the rule, and what they say of the key is not compared with the key's own record, which only the server does. In a tenant's chain that was imported from another store the rule starts again at the header's `v2_from_seq`, when the entry there is the tenant's `tenant.import` record, and nowhere else. `verify_exports` applies the same rule across its files; a clear entry that stands in a file before the first of these records in it is not found from that file alone, although encryption may have begun in an earlier one. A later release may allow more such records, or give one of those that begin the rule another form, and an older SDK then reports too much or too little, so verify an export with an SDK at least as new as the server that wrote it. An envelope that is not of the exact form is refused with `ExportError`.

An export whose range holds a sealed entry has a header of format `attenuo-audit-export-v4`, for every chain: with the `chain` member for a tenant's chain and the platform chain, and without it for the default chain. A sealed entry in a file of format v2 or v3 is refused with `ExportError`, which names its seq. A file of format v4 with no sealed entry is fine. No released server writes format v4, and version 0.6.0 of the package refuses it.

The record id of a sealed entry is on one entry only. An entry that repeats it, or a sealed entry with the id of an entry before it, fails at its seq (`first_bad_seq`). `verify_exports` compares all its files, however far apart: a copy of an archived record that was added to the log after the prune is found when the archive and the log are given together, and not by the log's export alone, which holds the id once. The `LinkProblem` names both seqs and the id. Two clear entries with one id are not looked at.

### Cross-checking shipped checkpoints

A checkpoint is signed with the server's own key, so someone who holds the host and the key can rewrite the log and sign it again. `[audit.sink]` ships each checkpoint off the host; `cross_check` compares an export with those copies (SR-21), like `attenuo audit verify --file --checkpoints`:

```python
from attenuo import cross_check, verify_export

assert verify_export("audit.jsonl", checkpoint_public_keys=keys).ok
cross = cross_check("audit.jsonl", "shipped.jsonl", checkpoint_public_keys=keys)
for m in cross.mismatches:  # in the order of the shipped file
    print(m.seq, m.line, m.reason)
for m in cross.anchors.mismatches:  # the shipped prune anchors
    print(m.seq, m.line, m.reason)
assert cross.ok  # both checks
```

`cross_check(export, shipped, *, checkpoint_public_keys, expect_head=False)` takes the export and the shipped file (the file sink's JSON Lines, webhook bodies one per line, or bare checkpoint lines) as paths or iterables of lines. For every shipped checkpoint inside the export's range it requires that the checkpoint verifies, that the export holds an identical one at that `seq`, and that the export's entry there hashes to the shipped `head_hash`. The `CrossCheckReport` has `ok`, `shipped`, `in_range`, `matched`, `beyond_range`, `last_shipped_seq` and `mismatches` (`seq`, `line`, `reason`): a checkpoint signed again after it was shipped, one deleted from the export, two different shipped copies for one `seq`, and a shipped copy that does not verify or whose envelope disagrees with itself. The reasons are the Rust ones, word for word. Run it next to `verify_export`, not instead. A shipped file that is not checkpoints raises `ExportError`; `parse_shipped` parses one on its own. A line may hold several objects written back to back (S3 objects joined with `cat`). `below_range` counts the shipped checkpoints before the export's range; the one at the header anchor's `through_seq` must name the anchor's `through_hash`. `beyond_range` counts the ones past its end.

With `expect_head=True` the export is to run to the head of the log, as with `attenuo audit verify --expect-head`. A shipped checkpoint past its end is then a mismatch, and so is a shipped prune anchor whose prune record is past it, or a shipped file with no checkpoint of an entry. An export with no entry ends at seq 0, whatever range its header names, so it fails against any shipped file. An export that starts after the newest shipped checkpoint fails too, unless its header holds the anchor of the prune before it, or its first entry follows the one that checkpoint signs. Collect the shipped copies first and export after that: a checkpoint signed in between is past the export's end too. The entries after the last shipped checkpoint are not covered.

The same file holds the signed anchor of each prune (`format` `attenuo-shipped-anchor-v1`). `cross_check` checks them as `attenuo audit verify --checkpoints` does and puts the result in `anchors`, an `AnchorCheckReport` with `shipped`, `checked`, `matched`, `beyond_range`, `mismatches` and `ok`. Each shipped anchor must verify and agree with its envelope. The anchor of the boundary right before the export's start must be the one in the export's header, and a header anchor that the file does not hold is a mismatch. The export's entry at the seq of a shipped prune's record, when it holds one, must hash to the anchor's `prune_entry_hash`. An anchor that says entries the export still holds were pruned means the log was rewound (a restored backup), reported as `REWOUND`. An export that holds the boundary of a shipped prune whose record is past its end was taken before that prune, or comes from a rewound log, and is reported too. `ok` is true only when both checks pass. `parse_shipped_anchors` reads the anchors into `ShippedAnchor`s on their own.

## Everything the package exports

Every public name of `attenuo` (its `__all__`), one line each, with the section that shows it in use. Everything here is importable from `attenuo` itself. `tests/test_readme_exports.py` fails when a name is added to `__all__`, or a public method to an exported class, without a line here.

| Name                                                      | What it is                                                                                                                                                                                                                                                                                                                             | Shown in                                                                |
| --------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| **Clients**                                               |                                                                                                                                                                                                                                                                                                                                        |                                                                         |
| `Client`                                                  | The HTTP client for the server, for agents: exchange, call tools, renew, inspect, approvals, AuthZEN. Use it in a `with` block or call `close()`.                                                                                                                                                                                      | [What is in it](#what-is-in-it)                                         |
| `AsyncClient`                                             | The `Client` API for `asyncio`. Use it in an `async with` block or call `aclose()`.                                                                                                                                                                                                                                                    | [Quickstart](#quickstart)                                               |
| `AdminClient`                                             | The client for the admin API (`/admin/*`), for operators. Besides the calls in [What is in it](#what-is-in-it), `operators_reload()` re-reads `[[admin.operators]]` from the server's config file and returns an `OperatorsReload`. Use it in a `with` block or call `close()`.                                                        | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `AsyncAdminClient`                                        | The `AdminClient` API for `asyncio`. Use it in an `async with` block or call `aclose()`.                                                                                                                                                                                                                                               | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `TokenRefresher`                                          | Keeps a token alive from a background thread: `start()`, `stop()`, and `tick()` to run what is due once.                                                                                                                                                                                                                               | [Keeping a token alive](#keeping-a-token-alive)                         |
| `AsyncTokenRefresher`                                     | The `TokenRefresher` for `asyncio`, run as a task.                                                                                                                                                                                                                                                                                     | [Keeping a token alive](#keeping-a-token-alive)                         |
| **Tokens**                                                |                                                                                                                                                                                                                                                                                                                                        |                                                                         |
| `Token`                                                   | A delegation token and what it says: `jwt`, `lease`, `expires_at`, `chain`, `claims`, `verified`. `str(token)` is the JWT.                                                                                                                                                                                                             | [What is in it](#what-is-in-it)                                         |
| `decode_token(jwt)`                                       | Reads a JWT into a `Token` without checking anything: not the signature, not the expiry, not the issuer. The result says whatever the sender wrote, and its `verified` is `False`.                                                                                                                                                     | [Reading a token](#reading-a-token-with-and-without-checking-it)        |
| `verify_token(jwt, jwks)`                                 | Checks the signature (`EdDSA` or `ES256`, see [Keys and algorithms](#keys-and-algorithms)) against a JWKS, then `typ` (header and claim), `exp`, `iss` and `aud` (compared with `issuer=` and `audience=` only when you pass them), and that `sub` and `act` match the chain. `nbf` and `iat` are not checked. A token bound to MCP endpoints (RFC 8707) is refused unless `resource=` is one of them, exactly; `ignore_resources=True` skips that for a caller that checks `Token.resources` itself. Returns a `Token` with `verified=True` or raises `VerificationError`. `Client.inspect(jwt, verify=True)` calls it with the server's JWKS, and takes the same `resource=`, `ignore_resources=` and `algorithms=`. Needs the `verify` extra. | [Reading a token](#reading-a-token-with-and-without-checking-it)        |
| `Chain`                                                   | The delegation chain of a token: `user`, `hops`, and `agents`, `leases`, `depth` and `current_agent` read from the hops.                                                                                                                                                                                                               | [Reading a token](#reading-a-token-with-and-without-checking-it)        |
| `Hop`                                                     | One step of a chain: `agent`, `capabilities`, `issued_at`, `expires_at`, `lease`.                                                                                                                                                                                                                                                      |                                                                         |
| `User`                                                    | The originating user the chain acts for: `subject`, `issuer`, `authenticated_at`, `attributes`.                                                                                                                                                                                                                                        | [Reading a token](#reading-a-token-with-and-without-checking-it)        |
| `Lease`                                                   | What `renew` returns: `lease`, `expires_at`, `expires_in`.                                                                                                                                                                                                                                                                             | [What is in it](#what-is-in-it)                                         |
| **Capabilities**                                          |                                                                                                                                                                                                                                                                                                                                        |                                                                         |
| `Capability`                                              | `server:tool` with argument constraints and run limits. `Capability.parse("github:read_file")` makes one from text, `to_json()` gives the JSON the server takes, `Capability.from_json(obj)` reads that back, and `with_limits(...)` sets run limits.                                                                                  | [Capabilities as text and JSON](#capabilities-as-text-and-json)         |
| `Equals`                                                  | Constraint: the argument equals this JSON value. A bare value in `Capability(...)` means the same.                                                                                                                                                                                                                                     | [Capabilities](#capabilities)                                           |
| `OneOf`                                                   | Constraint: the argument equals one of these values.                                                                                                                                                                                                                                                                                   | [Capabilities](#capabilities)                                           |
| `Prefix`                                                  | Constraint: the argument is a string starting with this text (a plain string comparison).                                                                                                                                                                                                                                              | [Capabilities](#capabilities)                                           |
| `PathPrefix`                                              | Constraint: the argument is a path at or below this one, compared by `/` segment.                                                                                                                                                                                                                                                      | [Capabilities](#capabilities)                                           |
| `Range`                                                   | Constraint: the argument is an integer between `min` and `max`, both inclusive.                                                                                                                                                                                                                                                        | [Capabilities](#capabilities)                                           |
| `Limits`                                                  | The run limits of one capability (`calls`, `sum`, `calls_per`, `distinct`). `to_json()`, `Limits.from_json(obj)` and `is_empty()`.                                                                                                                                                                                                     | [Run limits](#run-limits-on-a-child-token)                              |
| `ArgLimit`                                                | One limit over an argument: `arg`, `max`, and `derive="host"` to count URL hosts.                                                                                                                                                                                                                                                      | [Run limits](#run-limits-on-a-child-token)                              |
| `capabilities_to_json(caps)`                              | Turns `Capability` objects, `"server:tool"` strings (comma-separated is fine) and raw dicts into the JSON list the server takes.                                                                                                                                                                                                       | [Capabilities as text and JSON](#capabilities-as-text-and-json)         |
| `path_problem(path)`                                      | Why the server would refuse `path` for a `PathPrefix`, or `None` when it is a plain path.                                                                                                                                                                                                                                              | [Capabilities](#capabilities)                                           |
| **DPoP**                                                  |                                                                                                                                                                                                                                                                                                                                        |                                                                         |
| `DpopKey`                                                 | A private key that signs DPoP proofs. `DpopKey.generate()`, `DpopKey.load(path)` and `DpopKey.of(key_or_jwk)` make one; `proof(...)`, `sign_off(...)` and `client_assertion(...)` sign what the client sends; `sign(claims)` signs any proof claims (for tests); `private_jwk()` is the secret JWK for storage.                        | [Binding tokens to keys](#binding-tokens-to-keys-dpop)                  |
| `NonceCache`                                              | The latest `DPoP-Nonce` a server sent, for the next proof. `update(response)` records it.                                                                                                                                                                                                                                              | [Binding tokens to keys](#binding-tokens-to-keys-dpop)                  |
| `access_token_hash(token)`                                | The `ath` claim of a proof: base64url of the SHA-256 of the token.                                                                                                                                                                                                                                                                     |                                                                         |
| `jwk_thumbprint(jwk)`                                     | The RFC 7638 thumbprint of a public key, which a bound token carries as `cnf.jkt` (`Token.dpop_jkt`).                                                                                                                                                                                                                                  |                                                                         |
| `is_use_dpop_nonce(response)`                             | Whether an `httpx.Response` refused a proof because it lacked the server's nonce.                                                                                                                                                                                                                                                      |                                                                         |
| **Approvals**                                             |                                                                                                                                                                                                                                                                                                                                        |                                                                         |
| `call_hash(server, tool, arguments)`                      | The hash an approval is bound to, as the server computes it.                                                                                                                                                                                                                                                                           | [Approvals](#approvals)                                                 |
| `verify_approval_token(token, jwks, ...)`                 | Checks an approval token offline against the issuer's JWKS and returns its `ApprovalClaims`.                                                                                                                                                                                                                                           | [Approvals](#approvals)                                                 |
| `ApprovalClaims`                                          | The checked claims of an approval token: `approval_id`, `approver`, `by`, `chain_id`, `lease`, `call_hash` and the rest.                                                                                                                                                                                                               | [Approvals](#approvals)                                                 |
| **MCP clients and streaming**                             |                                                                                                                                                                                                                                                                                                                                        |                                                                         |
| `mcp_url(server_url, server)`                             | The MCP endpoint of one upstream, `<server_url>/mcp/<server>`, the name percent-encoded as one path segment.                                                                                                                                                                                                                           | [MCP clients](#mcp-clients)                                             |
| `mcp_headers(token)`                                      | The headers an MCP client must send with a bearer token.                                                                                                                                                                                                                                                                               | [MCP clients](#mcp-clients)                                             |
| `TokenAuth`                                               | An `httpx.Auth` that sends the current token (and a DPoP proof, with `dpop_key=`) on every request; httpx calls its `auth_flow`.                                                                                                                                                                                                       | [MCP clients](#mcp-clients)                                             |
| `discover_resource(endpoint, response=None, *, client=None)`, `discover_resource_async(...)` | Reads an MCP endpoint's challenge and RFC 9728 metadata, checks them, and returns the `resource` to pass to `exchange`. `discover_resource_async` is the `asyncio` form, with an `httpx.AsyncClient`. See [Finding the resource of an endpoint](#finding-the-resource-of-an-endpoint). |
| `metadata_url(endpoint, www_authenticate=None)`            | The URL of an endpoint's metadata, from its challenge or its well-known path, checked as `discover_resource` checks it; nothing is fetched. |
| `parse_challenges(values)`                                | The challenges of `WWW-Authenticate` field values, as `Challenge`s; raises `ResourceDiscoveryError` `malformed_challenge`. |
| `Challenge`                                               | One parsed challenge: `scheme`, `params` (names in lower case), `token68`. |
| `StreamEvent`                                             | One JSON-RPC message of a streamed `call_tool_stream` answer.                                                                                                                                                                                                                                                                          | [Streaming a call](#streaming-a-call)                                   |
| **Audit exports**                                         |                                                                                                                                                                                                                                                                                                                                        |                                                                         |
| `verify_export(path_or_lines, *, checkpoint_public_keys)` | Checks an audit export offline and returns an `ExportReport`.                                                                                                                                                                                                                                                                          | [Verifying an audit export offline](#verifying-an-audit-export-offline) |
| `cross_check(export, shipped, *, checkpoint_public_keys, expect_head=False)` | Compares an export with checkpoints shipped off the host and returns a `CrossCheckReport`.                                                                                                                                                                                                                                             | [Cross-checking](#cross-checking-shipped-checkpoints)                   |
| `verify_exports(files, *, checkpoint_public_keys)`        | Checks several exports, oldest first, as one log and returns an `ExportsReport`.                                                                                                                                                                                                                                                       | [Several files](#several-files-archives-and-the-retained-export)        |
| `parse_shipped(path_or_lines)`                            | Reads a shipped-checkpoint file into `ShippedLine`s.                                                                                                                                                                                                                                                                                   | [Cross-checking](#cross-checking-shipped-checkpoints)                   |
| `parse_shipped_anchors(path_or_lines)`                    | Reads the shipped prune anchors of the same file into `ShippedAnchor`s.                                                                                                                                                                                                                                                                | [Cross-checking](#cross-checking-shipped-checkpoints)                   |
| `entry_hash(seq, prev_hash, record)`                      | The SHA-256 (hex) that chains one audit entry to the one before.                                                                                                                                                                                                                                                                       | [Verifying an audit export offline](#verifying-an-audit-export-offline) |
| `ExportReport`                                            | The verdict of `verify_export`.                                                                                                                                                                                                                                                                                                        | [Verifying an audit export offline](#verifying-an-audit-export-offline) |
| `ExportChain`                                             | The chain a file was verified as, in `ExportReport.chain`: its tenant, its form, and whether the file vouches for the form.                                                                                                                                                                                                            | [Tenants' chains](#the-chain-of-a-tenant-and-the-platform-chain)        |
| `BadCheckpoint`                                           | One checkpoint of an export that failed, in `ExportReport.bad_checkpoints`: `seq` and `reason`.                                                                                                                                                                                                                                        | [Verifying an audit export offline](#verifying-an-audit-export-offline) |
| `BadAnchor`                                               | The header anchor of an export that failed, in `ExportReport.bad_anchors`: `through_seq` and `reason`.                                                                                                                                                                                                                                 | [Verifying an audit export offline](#verifying-an-audit-export-offline) |
| `ExportsReport`                                           | The verdict of `verify_exports`: `ok`, `files`, `links`, `from_genesis`, `from_anchor` and `pruned_through`.                                                                                                                                                                                                                           | [Several files](#several-files-archives-and-the-retained-export)        |
| `LinkProblem`                                             | Two files of a set that do not make one log, in `ExportsReport.links`: `earlier`, `later` (the same index twice when it is one file) and `reason`.                                                                                                                                                                                     | [Several files](#several-files-archives-and-the-retained-export)        |
| `CrossCheckReport`                                        | The verdict of `cross_check`.                                                                                                                                                                                                                                                                                                          | [Cross-checking](#cross-checking-shipped-checkpoints)                   |
| `ShippedLine`                                             | One parsed line of a shipped-checkpoint file: `line`, `checkpoint`, `inconsistency`.                                                                                                                                                                                                                                                   | [Cross-checking](#cross-checking-shipped-checkpoints)                   |
| `ShippedMismatch`                                         | One shipped checkpoint the export disagrees with, in `CrossCheckReport.mismatches`: `seq`, `line`, `reason`.                                                                                                                                                                                                                           | [Cross-checking](#cross-checking-shipped-checkpoints)                   |
| `AnchorCheckReport`                                       | The check of the shipped prune anchors, in `CrossCheckReport.anchors`: `shipped`, `checked`, `matched`, `beyond_range`, `mismatches`, `ok`.                                                                                                                                                                                            | [Cross-checking](#cross-checking-shipped-checkpoints)                   |
| `ShippedAnchor`                                           | One shipped prune anchor: `line`, `anchor`, `format`, `kid`, `signature`, `anchor_sha256`, `public_url`.                                                                                                                                                                                                                               | [Cross-checking](#cross-checking-shipped-checkpoints)                   |
| **Constants**                                             |                                                                                                                                                                                                                                                                                                                                        |                                                                         |
| `TOKEN_TYPE`                                              | `"attenuo+jwt"`, the header and claim `typ` of a delegation token.                                                                                                                                                                                                                                                                     |                                                                         |
| `APPROVAL_TOKEN_TYPE`                                     | `"attenuo-approval+jwt"`, the header `typ` of an approval token.                                                                                                                                                                                                                                                                       | [Approvals](#approvals)                                                 |
| `META_APPROVAL_KEY`                                       | `"dev.attenuo/approval"`, the `params._meta` key that carries an approval token on a retried call.                                                                                                                                                                                                                                     | [Approvals](#approvals)                                                 |
| `PROOF_TYPE`                                              | `"dpop+jwt"`, the `typ` of a DPoP proof.                                                                                                                                                                                                                                                                                               |                                                                         |
| `NONCE_HEADER`                                            | `"DPoP-Nonce"`, the response header that carries the server's DPoP nonce.                                                                                                                                                                                                                                                              |                                                                         |
| `USE_DPOP_NONCE`                                          | `"use_dpop_nonce"`, the error of a refusal that asks for a proof with the server's nonce.                                                                                                                                                                                                                                              |                                                                         |
| `DEFAULT_MAX_EVENT_BYTES`                                 | 16 MiB, the default bound on one event of a streamed call.                                                                                                                                                                                                                                                                             | [Streaming a call](#streaming-a-call)                                   |
| `ENTRY_HASH_SEALED_VERSION`                               | `"attenuo-audit-entry-v3"`, the same for a sealed entry.                                                                                                                                                                                                                                                                               | [Sealed entries](#sealed-entries)                                       |
| `ENTRY_HASH_VERSION`                                      | `"attenuo-audit-entry-v2"`, the first element of what an entry hash covers.                                                                                                                                                                                                                                                            | [Verifying an audit export offline](#verifying-an-audit-export-offline) |
| `EXPORT_FORMAT`                                           | `"attenuo-audit-export-v2"`, the `format` of the header in an export of the default chain.                                                                                                                                                                                                                                             | [Verifying an audit export offline](#verifying-an-audit-export-offline) |
| `EXPORT_FORMAT_V3`                                        | `"attenuo-audit-export-v3"`, the `format` of the header in an export of a tenant's chain or of the platform chain.                                                                                                                                                                                                                     | [Tenants' chains](#the-chain-of-a-tenant-and-the-platform-chain)        |
| `EXPORT_FORMAT_V4`                                        | `"attenuo-audit-export-v4"`, the `format` of the header in an export of any chain whose range holds a sealed entry.                                                                                                                                                                                                                    | [Sealed entries](#sealed-entries)                                       |
| `SHIPPED_FORMAT`                                          | `"attenuo-shipped-checkpoint-v1"`, the `format` of a shipped checkpoint.                                                                                                                                                                                                                                                               | [Cross-checking](#cross-checking-shipped-checkpoints)                   |
| `SHIPPED_ANCHOR_FORMAT`                                   | `"attenuo-shipped-anchor-v1"`, the `format` of a shipped prune anchor.                                                                                                                                                                                                                                                                 | [Cross-checking](#cross-checking-shipped-checkpoints)                   |
| `PRUNE_TOOL`                                              | `"admin.audit.prune"`, the `tool` of a prune's own audit record.                                                                                                                                                                                                                                                                       | [Verifying an audit export offline](#verifying-an-audit-export-offline) |
| `TENANT_IMPORT_TOOL`                                      | `"tenant.import"`, the `tool` of the record of an import.                                                                                                                                                                                                                                                                              | [Tenants' chains](#the-chain-of-a-tenant-and-the-platform-chain)        |
| `TENANCY_ENABLE_TOOL`                                     | `"tenancy.enable"`, the `tool` of the records written when tenancy is turned on.                                                                                                                                                                                                                                                       | [Tenants' chains](#the-chain-of-a-tenant-and-the-platform-chain)        |
| `GENESIS_HASH`                                            | Sixty-four zeros, the `prev_hash` of the first entry of a log.                                                                                                                                                                                                                                                                         | [Verifying an audit export offline](#verifying-an-audit-export-offline) |
| **Results of client calls**                               |                                                                                                                                                                                                                                                                                                                                        |                                                                         |
| `ToolResult`                                              | An allowed `call_tool`: `text`, `content`, `is_error`, `decision_id`.                                                                                                                                                                                                                                                                  | [What is in it](#what-is-in-it)                                         |
| `Tool`                                                    | One entry of `list_tools`: `name`, `description`, `input_schema`.                                                                                                                                                                                                                                                                      | [What is in it](#what-is-in-it)                                         |
| `Approval`                                                | An approval as `get_approval` and the admin approval calls return it.                                                                                                                                                                                                                                                                  | [Approvals](#approvals)                                                 |
| `AuthzenDecision`                                         | The answer of `authzen_evaluate`; a deny is a falsy decision, not an exception.                                                                                                                                                                                                                                                        | [AuthZEN batches](#authzen-batches-and-discovery)                       |
| `AuthzenEntryError`                                       | Why one entry of an AuthZEN batch failed.                                                                                                                                                                                                                                                                                              | [AuthZEN batches](#authzen-batches-and-discovery)                       |
| `AuthzenConfiguration`                                    | The AuthZEN discovery document, from `authzen_configuration()`.                                                                                                                                                                                                                                                                        | [AuthZEN batches](#authzen-batches-and-discovery)                       |
| `AuthzenAction`                                           | One tool an AuthZEN action search allows.                                                                                                                                                                                                                                                                                              | [AuthZEN action search](#authzen-action-search)                         |
| `AuthzenActionPage`                                       | One page of an AuthZEN action search.                                                                                                                                                                                                                                                                                                  | [AuthZEN action search](#authzen-action-search)                         |
| **Results of admin calls**                                |                                                                                                                                                                                                                                                                                                                                        |                                                                         |
| `AdminIdentity`                                           | Who the admin token is, from `whoami()`.                                                                                                                                                                                                                                                                                               | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `RevokeResult`                                            | The answer of `revoke_lease`.                                                                                                                                                                                                                                                                                                          | [Revoking](#admin-revoking-by-user-chain-or-session)                    |
| `SelectorRevocation`                                      | The answer of `revoke_by_selector`.                                                                                                                                                                                                                                                                                                    | [Revoking](#admin-revoking-by-user-chain-or-session)                    |
| `LeaseStatus`                                             | The answer of `lease_status`: `active`, `parent`, `expires_at`, `revoked_at`, `revoke_reason`.                                                                                                                                                                                                                                         | [What is in it](#what-is-in-it)                                         |
| `LeaseTree`                                               | The answer of `lease_tree`: what a revoke of the lease would reach.                                                                                                                                                                                                                                                                    | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `LeaseNode`                                               | One lease of a `LeaseTree`, in its `nodes` and `ancestors`.                                                                                                                                                                                                                                                                            | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `UnopenedAgent`                                           | A lease of a `LeaseTree` whose `agent` cannot be read, in `agents_unopened`, and why.                                                                                                                                                                                                                                                  | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `LeaseUserWindows`                                        | The `user_windows` of a `LeaseTree`.                                                                                                                                                                                                                                                                                                   | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `LeaseUserWindow`                                         | One per-user window in `LeaseUserWindows.windows`: what every run of the user was allowed in this hour or day.                                                                                                                                                                                                                         | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `BudgetRefund`                                            | The answer of `refund_budget`.                                                                                                                                                                                                                                                                                                         | [Refunding](#admin-refunding-a-budget-charge)                           |
| `AuditEntry`                                              | One row of the hash-chained audit log.                                                                                                                                                                                                                                                                                                 | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `AuditPage`                                               | One page of `audit_query`.                                                                                                                                                                                                                                                                                                             | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `AuditEntryDetail`                                        | The answer of `audit_entry` and `audit_record`: the entry with its context.                                                                                                                                                                                                                                                            | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `LeaseState`                                              | A lease named in an audit record as the registry sees it now, in `AuditEntryDetail.lease_states`.                                                                                                                                                                                                                                      | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `CheckpointPage`                                          | One page of `audit_checkpoints`.                                                                                                                                                                                                                                                                                                       | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `VerifyReport`                                            | The answer of `audit_verify`: `ok` (the chain), `entries`, `first_bad_seq`, `span_counts_ok` and `span_count_mismatches`.                                                                                                                                                                                                              | [What is in it](#what-is-in-it)                                         |
| `SpanCountMismatch`                                       | One run in `VerifyReport.span_count_mismatches`: `chain_id`, `counted`, `recorded`, `recorded_unreadable`.                                                                                                                                                                                                                             | [What is in it](#what-is-in-it)                                         |
| `ApprovalPage`                                            | One page of `approvals`.                                                                                                                                                                                                                                                                                                               | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `PolicySet`                                               | The answer of `policies()`: the policy set in force.                                                                                                                                                                                                                                                                                   | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `PolicyCheck`                                             | The answer of `policy_check()`: the policy file on disk, linted.                                                                                                                                                                                                                                                                       | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `PolicyReload`                                            | The answer of `policy_reload()`: `policy_ids` and `warnings`.                                                                                                                                                                                                                                                                          | [What is in it](#what-is-in-it)                                         |
| `OperatorsReload`                                         | The answer of `operators_reload()`: the operator names `added`, `removed` and `changed`.                                                                                                                                                                                                                                               |                                                                         |
| `AgentsReload`                                            | The answer of `agents_reload()`: `agents` and `peps`, `restart_needed`, `warnings`, `restart_warnings`, `audit_id`.                                                                                                                                                                                                                    | [Reloading](#admin-reloading-agents-and-keys)                           |
| `ClientListChanges`                                       | One list of an `AgentsReload`: `count`, `sha256`, `added`, `removed`, `changed`.                                                                                                                                                                                                                                                       | [Reloading](#admin-reloading-agents-and-keys)                           |
| `KeysReload`                                              | The answer of `keys_reload()`: the signing, verifying and audit key ids before and after, the signature limits it changed, and the `warnings`.                                                                                                                                                                                         | [Reloading](#admin-reloading-agents-and-keys)                           |
| `KeysReloadRefusal`                                       | Why the reload after a withdrawal was refused (`KeysReload.refused`): `error` and `detail`.                                                                                                                                                                                                                                            | [Reloading](#admin-reloading-agents-and-keys)                           |
| `KeysWithdrawal`                                          | What `keys_reload(withdraw_delegated_keys=True)` withdrew (`KeysReload.withdrawal`), by key id.                                                                                                                                                                                                                                        | [Reloading](#admin-reloading-agents-and-keys)                           |
| `PrunePlan`                                               | The answer of `audit_prune_plan()`: the largest boundary the guards allow.                                                                                                                                                                                                                                                             | [Pruning](#admin-pruning-the-audit-log)                                 |
| `PruneGuards`                                             | `PrunePlan.guards`: the bound each guard sets, and `limited_by`.                                                                                                                                                                                                                                                                       | [Pruning](#admin-pruning-the-audit-log)                                 |
| `AutoPrune`                                               | `PrunePlan.auto`: the automatic prune's `keep_seconds`, `interval_seconds`, `max_entries_per_run`, `archive_dir` and `last_run`; `None` unless the server runs with `prune = "auto"`.                                                                                                                                                  | [Pruning](#admin-pruning-the-audit-log)                                 |
| `AutoPruneRun`                                            | `AutoPrune.last_run`: `at`, `outcome` (`pruned`, `skipped`, `failed`), `reason`, `through`, `prune_seq`, `detail`, `archive`.                                                                                                                                                                                                          | [Pruning](#admin-pruning-the-audit-log)                                 |
| `PruneResult`                                             | The answer of `audit_prune()`: the prune record's seq, the anchor, both checkpoints, `deleting`, `shipped`, `already`.                                                                                                                                                                                                                 | [Pruning](#admin-pruning-the-audit-log)                                 |
| `PruneShipped`                                            | `PruneResult.shipped`: what `[audit.sink]` did with the anchor.                                                                                                                                                                                                                                                                        | [Pruning](#admin-pruning-the-audit-log)                                 |
| `AuditAnchor`                                             | A signed prune anchor, with its `state` and `shipped_at` when stored.                                                                                                                                                                                                                                                                  | [Pruning](#admin-pruning-the-audit-log)                                 |
| `AnchorPage`                                              | One page of `audit_anchors()`.                                                                                                                                                                                                                                                                                                         | [Pruning](#admin-pruning-the-audit-log)                                 |
| `PolicyEvaluation`                                        | The answer of `policy_evaluate`, a dry-run decision.                                                                                                                                                                                                                                                                                   | [A dry run](#admin-a-dry-run-with-a-stated-budget)                      |
| `EvaluationBudget`                                        | `PolicyEvaluation.budget`: what the matching run limits have left.                                                                                                                                                                                                                                                                     | [A dry run](#admin-a-dry-run-with-a-stated-budget)                      |
| `EvaluationLabels`                                        | `PolicyEvaluation.labels`: the run's output labels the dry run decided with.                                                                                                                                                                                                                                                           | [A dry run](#admin-a-dry-run-with-a-stated-budget)                      |
| `EvaluationUsage`                                         | `PolicyEvaluation.usage`: the run usage the dry run decided with.                                                                                                                                                                                                                                                                      | [A dry run](#admin-a-dry-run-with-a-stated-budget)                      |
| **Inputs to client calls**                                |                                                                                                                                                                                                                                                                                                                                        |                                                                         |
| `AuditFilter`                                             | The filters of `audit_query` and `audit_iter`.                                                                                                                                                                                                                                                                                         | [Admin](#admin-querying-the-audit-log-lease-trees-policies)             |
| `AuthzenEvaluation`                                       | One call to decide in `authzen_evaluate_batch`.                                                                                                                                                                                                                                                                                        | [AuthZEN batches](#authzen-batches-and-discovery)                       |
| `StatedBudget`                                            | The run-limit state a dry run decides in, instead of the stored one.                                                                                                                                                                                                                                                                   | [A dry run](#admin-a-dry-run-with-a-stated-budget)                      |
| `StatedUsage`                                             | The run usage a dry run decides with.                                                                                                                                                                                                                                                                                                  | [A dry run](#admin-a-dry-run-with-a-stated-budget)                      |
| `StatedSession`                                           | The output labels a dry run decides with.                                                                                                                                                                                                                                                                                              | [A dry run](#admin-a-dry-run-with-a-stated-budget)                      |
| `StatedApproval`                                          | Decide the dry run as a retry that carries a granted approval.                                                                                                                                                                                                                                                                         | [A dry run](#admin-a-dry-run-with-a-stated-budget)                      |
| **Errors**                                                |                                                                                                                                                                                                                                                                                                                                        |                                                                         |
| `AttenuoError`                                            | The base class of every error the SDK raises.                                                                                                                                                                                                                                                                                          | [Errors](#errors)                                                       |
| `ApiError`                                                | The server answered an error status; `code` is its stable code.                                                                                                                                                                                                                                                                        | [Errors](#errors)                                                       |
| `Denied`                                                  | The proxy denied a call (JSON-RPC `-32003`); `reason` and `decision_id`.                                                                                                                                                                                                                                                               | [Errors](#errors)                                                       |
| `ApprovalRequired`                                        | A policy held the call for an approval (`-32008`).                                                                                                                                                                                                                                                                                     | [Approvals](#approvals)                                                 |
| `ApprovalDeclined`                                        | Asking again for a call declined a short time ago is blocked (`-32003`, `approval_declined`).                                                                                                                                                                                                                                          | [Approvals](#approvals)                                                 |
| `ApprovalNotGranted`                                      | Waiting for an approval ended without a grant.                                                                                                                                                                                                                                                                                         | [Approvals](#approvals)                                                 |
| `Unauthorized`                                            | HTTP 401: the bearer is missing, malformed, expired or not the server's.                                                                                                                                                                                                                                                               | [Errors](#errors)                                                       |
| `RateLimited`                                             | HTTP 429: over a rate limit of the server; no decision was made.                                                                                                                                                                                                                                                                       | [Load refusals](#load-refusals)                                         |
| `Unavailable`                                             | HTTP 503 from the server itself; no decision was made.                                                                                                                                                                                                                                                                                 | [Load refusals](#load-refusals)                                         |
| `RpcError`                                                | A JSON-RPC error that is not a denial.                                                                                                                                                                                                                                                                                                 | [Errors](#errors)                                                       |
| `TransportError`                                          | The request got no answer (connection, TLS or proxy failure, or a timeout).                                                                                                                                                                                                                                                            | [Errors](#errors)                                                       |
| `TransportTimeout`                                        | A `TransportError` because a timeout ran out.                                                                                                                                                                                                                                                                                          | [Errors](#errors)                                                       |
| `ResourceDiscoveryError`                                  | `discover_resource` did not find the resource, or did not use what the network said; `reason` is a stable code. |
| `RefreshError`                                            | A token refresher gave up.                                                                                                                                                                                                                                                                                                             | [Keeping a token alive](#keeping-a-token-alive)                         |
| `VerificationError`                                       | A token failed a local check (signature, expiry, issuer, ...).                                                                                                                                                                                                                                                                         | [Reading a token](#reading-a-token-with-and-without-checking-it)        |
| `ExportError`                                             | The input is not an audit export (or shipped file) this version can check.                                                                                                                                                                                                                                                             | [Verifying an audit export offline](#verifying-an-audit-export-offline) |
| `BudgetLimit`                                             | One run-limit counter, on a `budget_exhausted` denial and in a dry run.                                                                                                                                                                                                                                                                | [Errors](#errors)                                                       |
| `RunUsage`                                                | The run's usage that a denial reports.                                                                                                                                                                                                                                                                                                 | [Errors](#errors)                                                       |
| `UserWindow`                                              | The user's usage across runs in the current hour and day, on a denial.                                                                                                                                                                                                                                                                 | [Errors](#errors)                                                       |
| `WindowUsage`                                             | The calls and amount of one window of a `UserWindow`.                                                                                                                                                                                                                                                                                  | [Errors](#errors)                                                       |
| `UntrustedArg`                                            | An argument a denial says copies an untrusted result of the run.                                                                                                                                                                                                                                                                       | [Errors](#errors)                                                       |

`BudgetLimit` and the `Stated*` inputs also have `to_json()`, the JSON the server reads or writes for them.

### Reading a token with and without checking it

`decode_token` only splits and decodes the JWT. It does not look at the signature, so anyone can hand you a token that decodes to any user and any capabilities. Use it to show what a token claims, never to decide anything. `verify_token` is the one that checks. The server checks every token it is sent either way, so this matters for code that reads a token itself, such as a service that receives one from an agent.

What `verify_token` checks, and what it does not:

- **`typ` must be exactly `attenuo+jwt`, in the header and in the claims.** Another kind of JWT signed with the same key, such as an approval token, is refused. Every delegation token the server issues has both.
- **Issuer and audience are checked only when you pass them** (`issuer=` and `audience=`). Without them, `iss` and `aud` only have to be present, so any token signed by a key in the JWKS passes, whatever server or audience it was issued for. Pass both in production.
- **Fetch the JWKS over `https://`**, unless the server is on your own machine: its keys decide which tokens pass. The SDK prints no warning when it fetches one over `http://`.
- **`nbf` and `iat` are not checked.** Only `exp` is compared with the clock.
- Not checked either: the detached `ou_sig` over the user block, the chain's own rules (each hop's expiry, and that each hop narrows the one before it), and the header's `crit`. The server checks all of these on every request.

```python
import base64
import json
import os

import httpx

from attenuo import AdminClient, VerificationError, decode_token, verify_token

URL = "http://127.0.0.1:8080"
admin = AdminClient(URL, os.environ["ATTENUO_ADMIN_TOKEN"])
jwt = admin.mint_root_dev("alice", "https://idp.example", "planner", ["github:*"]).jwt  # dev only
jwks = httpx.get(f"{URL}/.well-known/jwks.json").json()

tok = verify_token(jwt, jwks, audience="attenuo")  # in production also pin issuer=
print(tok.chain.user.subject, tok.chain.agents, tok.verified)  # alice ('planner',) True

# Change the user in the payload and keep the old signature.
head, payload, sig = jwt.split(".")
claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
claims["sub"] = claims["chain"]["originating_user"]["subject"] = "mallory"
body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
forged = f"{head}.{body}.{sig}"

print(decode_token(forged).subject, decode_token(forged).verified)  # mallory False
try:
    verify_token(forged, jwks)
except VerificationError as e:
    print("refused:", e)  # refused: signature does not match the server's key
```

### Keys and algorithms

`verify_token` and `verify_approval_token` accept a signature by an Ed25519 key (`EdDSA`) or by a P-256 key (`ES256`). No released attenuo server signs with a P-256 key; a server that does later needs no other version of this SDK. Ed25519 is the default. ES256 will be a further choice, once a server can sign with it, for deployments whose token key may not leave a key service. Neither is safe against a large quantum computer.

- **The kind of a key fixes its algorithm.** With a `kid` in the header, that key of the JWKS is used and `alg` must be its algorithm. Without one, each key of the header's `alg` is tried. Nothing else in the header names a key: `jwk`, `jku`, `x5c` and `x5u` are not read.
- **A key that cannot be used is skipped**: one of another kind, one whose `alg` or `use` says something else than its kind, one with a coordinate that is missing or is not 32 bytes, a P-256 key that is not a point on the curve, and a weak Ed25519 key. The error says why when the token names that key. Of two usable keys with one `kid`, the first is used, so give each its own.
- **A signature has one form**: 64 bytes, for `ES256` with the lower `S`, and each part of the token in base64url without padding and with its unused bits zero.
- **`algorithms` narrows what is accepted.** To take Ed25519 alone, pass `algorithms=["EdDSA"]`.

### Capabilities as text and JSON

```python
from attenuo import Capability, Prefix, capabilities_to_json

print(Capability.parse("github:read_file") == Capability("github", "read_file"))  # True

cap = Capability("github", "read_file", repo=Prefix("alice/")).with_limits(calls=5)
wire = cap.to_json()  # the JSON the server takes and sends back
print(wire["constraints"])  # {'repo': {'op': 'prefix', 'value': 'alice/'}}
print(wire["limits"])  # {'calls': 5}
print(Capability.from_json(wire) == cap)  # True
print(len(capabilities_to_json("github:read_file,github:create_issue")))  # 2
```

`Capability.parse` takes `server:tool` only, with no constraints or limits; add those with keyword arguments and `with_limits`.

## Development

```sh
cd sdk/python
pip install -e '.[dev]'
ruff check --config pyproject.toml . ../../examples/python-agent
ruff format --check --config pyproject.toml . ../../examples/python-agent
mypy --strict src tests ../../examples/python-agent
pytest -rf                   # unit tests, no server needed
ATTENUO_INTEGRATION=1 pytest -rf -m integration   # builds and starts the real server (needs cargo)
```

Keep `-rf`: it prints the name of every failed test in the summary, which a long run otherwise scrolls away.

The integration test builds `attenuo-server` and the `fake_mcp` example, starts both on free ports, and replays the [GitHub leak scenario](https://github.com/attenuo-dev/attenuo/blob/main/examples/github-leak-demo/README.md) through the SDK: dev root mint, exchange, an allowed call, a policy denial, a capability denial, revocation, `lease_revoked`, and an audit chain check. Other tests cover DPoP, server nonces (sync and async), refresh, the cap of 32 pending approvals per run, a `decimal` catalog input (on a stack of its own, with `amount = "decimal"` for `read_file` and a policy comparing it), the examples, offline export verification across Rust, Python and TypeScript, an export filtered on `tool` and `decision`, and revocation by chain and by MCP session (the session test starts a stack of its own: the fake upstream gives every caller the same session id and the proxy binds it to the first). `test_call_tool_stream_relays_events_and_raises_on_revocation` starts one with `fake_mcp --sse` and `[proxy] stream_recheck_seconds = 1`: a streamed answer arrives as a notification then the result, and a call the upstream holds open (`hold_ms`) is cut by the proxy when the lease is revoked, raising `Denied` with the `stream.end` record's id.

## Limits

- The server's JSON-RPC and header behaviour is what is implemented in this repository today. Nothing here is tested against a server of another version.
- `call_tool` reads the whole response and returns the first JSON-RPC result or error in it; `call_tool_stream` yields a streamed answer as it arrives. Neither answers server-initiated requests (sampling, elicitation) or resumes a broken stream with `Last-Event-ID`: `call_tool_stream` yields such requests and keeps the id, but replying and resuming need a full MCP client with `attenuo.mcp`. Through attenuo such requests reach the client only from an upstream whose `[[upstreams]]` entry allows them (`allow_sampling`, `allow_elicitation`, off by default).
- Hop-0 exchange (`client_id`/`client_secret`) is covered by unit tests against a mock transport, and was run once against Keycloak 26.8.2 in dev mode on loopback (`scripts/live-keycloak-smoke.sh`, not part of CI); not against a hosted IdP.
