# Workload Authorization Grant demo (experimental)

> **The Workload Identity Provider in this demo is a mock, for demonstration only.** It is a small local program (`crates/attenuo-server/examples/mock_wip.rs`) that signs a grant for any workload name anyone asks for, with no check at all. Never point a real deployment at it. Everything else is the real attenuo-server with its real grant intake.

This demo shows attenuo's experimental support for draft-carleton-workload-authz-grant-02 ("Workload Authorization Grant", an individual Internet-Draft). A platform that runs agents has a Workload Identity Provider (WIP). The WIP signs a short-lived JWT, a grant, whose `sub` names one agent. The agent sends the grant to attenuo's `POST /token` and gets a narrowed, short-lived attenuo token, with no client registration of its own and no `[[agents]]` or `[[root_grants]]` entry for it. The operator registers the WIP once, in `[[wag_issuers]]`, with a ceiling for every token from it. The draft may change, and so may this feature: the entry pins the revision with `profile`.

| Who | Holds |
| --- | --- |
| the WIP | one `[[wag_issuers]]` entry: `client_auth = "none"`, keys from its `jwks_url`, ceiling `db:query` and `db:create_table`, `roles` copied from each grant |
| `db-agent-7` | a grant with `roles = ["databases-team"]`; becomes the principal `wag/wip/db-agent-7` |
| `report-bot` | a grant with no roles; becomes `wag/wip/report-bot` |

The Cedar policy lets any workload read, and lets only a workload whose grant says `databases-team`, from this WIP, create a table. `drop_database` is outside the ceiling, so no token from this WIP can ever carry it.

## Run it

```sh
examples/wag-demo/run.sh
```

It needs a Rust toolchain, `curl` and `python3`, and no network beyond loopback. It starts three local processes on free ports: the mock WIP, attenuo-server and the fake MCP server the other examples use (here with the tools `query`, `create_table` and `drop_database`, named `db`). Everything lives in a temp directory that an exit trap removes (`KEEP=1` keeps it for the logs); `ATTENUO_BIN_DIR=DIR` uses prebuilt binaries (`attenuo-server`, `attenuo`, `examples/fake_mcp`, `examples/mock_wip`) instead of `cargo build`. The script checks the exit status and the outcome of every step, the audit entry count (6) and the number of calls that reached the upstream (1), and exits non-zero if anything comes out differently. CI runs it with the other demos.

## The mock WIP

`mock_wip` binds `127.0.0.1` only and makes a new P-256 key each time it starts. Its URL is the issuer.

| Route | Answer |
| --- | --- |
| `GET /jwks` | the public key (`kid` `wip-key-1`, ES256) |
| `GET /demo/wag?sub=<id>&lifetime=<s>&roles=<a,b>` | a fresh grant: header `typ` `oauth-wag+jwt`, `aud` attenuo's issuer, a new `jti`, valid for `lifetime` seconds (default 120), `roles` as given (`databases-team` when absent, none when empty) |

`/demo/wag` is not part of the draft. It stands in for however a platform hands its agent a grant. It is a Cargo example of `attenuo-server`, so it is never in a release build or the container image.

## What happens

| Step | Who | Request | Result | Why |
| --- | --- | --- | --- | --- |
| 1 | `db-agent-7` | gets a grant from the WIP | a grant, printed decoded | `typ` `oauth-wag+jwt`, `iss` the WIP, `aud` attenuo, `sub` `db-agent-7`, a name attenuo has never seen. |
| 2 | `db-agent-7` | `POST /token` with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, the grant as `assertion`, and `resource` = attenuo's `/mcp/db` endpoint; no client credentials | token issued, `expires_in` 120 | attenuo fetches the WIP's keys from the entry's `jwks_url` and checks `typ`, `alg`, the signature, `iss`, `aud`, `exp`, `iat`, the lifetime bound, `jti` and `sub`. A request that names only `resource` asks for the entry's ceiling cut down to that server. The token never outlives the grant. |
| 3 | | `token inspect --verify` | user and agent `wag/wip/db-agent-7`, issuer the WIP, `roles=["databases-team"]`, `mfa=false` | The workload is the run's originating principal: `subject_prefix` followed by `sub`. |
| 4 | `db-agent-7` | `create_table` | allowed, reaches upstream | Inside the token, and the policy allows `databases-team`. |
| 5 | `db-agent-7` | `drop_database` | denied, `capability_denied` | Outside the entry's ceiling, so outside the token. |
| 6 | `report-bot` | redeems a grant with no roles, then `create_table` | token issued, then denied, `policy_deny` | The token allows the call; the Cedar policy does not, without the role. |
| 7 | `db-agent-7` | the first grant again | refused, `invalid_grant` / `replayed` | Each grant is used once. The draft does not require this; attenuo does. |
| 8 | `db-agent-8` | a grant that lives an hour | refused, `invalid_grant` / `wag_lifetime_too_long` | The entry takes grants of at most 300 seconds (`max_assertion_lifetime_seconds`). |
| 9 | anyone | a grant as the `actor_token` of an exchange | refused, `actor_token_typ_mismatch` | An `[[actor_trust]]` entry trusts the same WIP's key here, and the grant is still refused for its header `typ`: a grant is never taken as an actor token. |
| 10 | operator | `audit tail`, `audit verify` | 6 entries, chain OK | Two `token.root` records, the allowed call and its `tool_result`, and the two denials. Refusals at `POST /token` are not audited. |

At the end the script prints what the fake server received (one `tools/call`, the `create_table` of step 4) and what the mock WIP served (four grants and its key set, fetched once by attenuo).

## What this shows and what it does not

It shows the intake end to end on loopback: a grant from a WIP, the checks, the workload as the principal, the ceiling, a Cedar decision on a claim the grant carried, single use, the lifetime bound and the refusal of a grant as an actor token. It does not show a real WIP, `client_auth = "platform"`, `require_dpop`, the scope map or the per-entry rate limit; the [identity providers guide](../../docs/guides/identity-providers.md#workload-authorization-grant-experimental) and the [configuration reference](../../docs/reference/config.md#wagissuers) cover those. With `client_auth = "none"` a grant is a bearer credential until it is used or expires.

## Transcript

Output of `examples/wag-demo/run.sh` from one real run. Ports, ids and timestamps differ on every run, and tokens are shortened for display.

```text
== Setup
# Mock WIP (demonstration only) at http://127.0.0.1:40865; attenuo at http://127.0.0.1:38429 trusts it in [[wag_issuers]]
# (experimental, profile draft-carleton-workload-authz-grant-02, client_auth = "none").
# attenuo proxies a fake database MCP server at port 49683 as 'db'. [dev] allow_root_mint = false.

== 1. The platform's WIP signs a grant for a workload attenuo has never seen
# The mock's /demo/wag stands in for however the platform hands its agent a grant.
$ curl -sSf "$WIP/demo/wag?sub=db-agent-7"
eyJ0eXAiOiJvYXV0aC13YWcr...
$ jwt_claims "$WAG"
header  {"typ": "oauth-wag+jwt", "alg": "ES256", "kid": "wip-key-1"}
claims  {
  "iss": "http://127.0.0.1:40865",
  "aud": "http://127.0.0.1:38429",
  "sub": "db-agent-7",
  "iat": 1797269441,
  "exp": 1797269561,
  "jti": "2f7cb304-dabc-4963-b5ed-83d7f1427486",
  "roles": [
    "databases-team"
  ]
}

== 2. Hop 0: the agent redeems the grant at POST /token, naming only the resource
# No client credentials: the grant alone. attenuo fetches the WIP's keys from the entry's
# jwks_url, checks typ, alg, the signature, iss, aud, exp, iat, the lifetime bound, jti and sub,
# and gives the entry's ceiling cut down to the db server: db:query and db:create_table.
$ redeem "$WAG" | pretty
{
  "access_token": "eyJ0eXAiOiJhdHRlbnVvK2p3...",
  "issued_token_type": "urn:ietf:params:oauth:token-type:jwt",
  "token_type": "Bearer",
  "expires_in": 120,
  "lease": "faa46bc6-720c-4944-b5e8-0ba33635ac79"
}

== 3. The token: the workload is the originating principal and the root agent
$ printf "%s\n" "$TOKEN" | attenuo token inspect - --verify
user wag/wip/db-agent-7  (issuer http://127.0.0.1:40865)
  authenticated 2026-12-14T17:30:41Z
  attributes mfa=false, roles=["databases-team"]
└─ agent wag/wip/db-agent-7  <- holds this token
     can   db:create_table, db:query
     until 2026-12-14T17:32:41Z (in 1m 59s)
     lease faa46bc6-720c-4944-b5e8-0ba33635ac79

iss http://127.0.0.1:38429   aud attenuo   jti a3fc7e14-f5cc-4ae5-895a-8e4afc012797
resources http://127.0.0.1:38429/mcp/db
kid XNXc1Or1vi5MVCPEU3ZaWw   ou_kid XNXc1Or1vi5MVCPEU3ZaWw
exp 2026-12-14T17:32:41Z (in 1m 59s)
may_act (absent): any authenticated agent may exchange this token
verified: signature, type, issuer, audience, expiry, chain

== 4. The workload creates a table: allowed (its grant says roles = [databases-team])
$ ATTENUO_TOKEN="$TOKEN" attenuo call --upstream db --tool create_table --arg name=orders
ALLOWED
{"arguments":{"name":"orders"},"name":"create_table"}

== 5. The workload drops a database: denied, outside the entry's ceiling
$ ATTENUO_TOKEN="$TOKEN" attenuo call --upstream db --tool drop_database --arg name=prod
DENIED  capability_denied
decision 26e4ccb1-0981-4ef5-80bd-6061f48f3b35

== 6. Another workload, whose grant carries no role, creates a table: denied by Cedar
$ curl -sSf "$WIP/demo/wag?sub=report-bot&roles="
eyJ0eXAiOiJvYXV0aC13YWcr...
$ redeem "$WAG2" | pretty
{
  "access_token": "eyJ0eXAiOiJhdHRlbnVvK2p3...",
  "issued_token_type": "urn:ietf:params:oauth:token-type:jwt",
  "token_type": "Bearer",
  "expires_in": 120,
  "lease": "c8f946a6-14b4-4787-9047-18dd63859481"
}
$ ATTENUO_TOKEN="$TOKEN2" attenuo call --upstream db --tool create_table --arg name=scratch
DENIED  policy_deny
decision b258ac53-4f9f-4e1d-ac2b-f5d86d6f5018

== 7. The first grant a second time: refused, each grant is used once
$ redeem "$WAG" | pretty
{
  "error": "invalid_grant",
  "code": "replayed",
  "detail": "this credential was already used; present a fresh one",
  "error_description": "replayed"
}

== 8. A grant that lives an hour: refused, the entry takes at most 300 seconds
$ curl -sSf "$WIP/demo/wag?sub=db-agent-8&lifetime=3600"
eyJ0eXAiOiJvYXV0aC13YWcr...
$ redeem "$LONG" | pretty
{
  "error": "invalid_grant",
  "code": "wag_lifetime_too_long",
  "detail": "wag_lifetime_too_long",
  "error_description": "wag_lifetime_too_long"
}

== 9. A grant as an actor token: refused for its typ, though [[actor_trust]] trusts the same key
$ curl -sSf "$WIP/demo/wag?sub=db-agent-7"
eyJ0eXAiOiJvYXV0aC13YWcr...
$ curl -sS "$ATTENUO_SERVER/token" \
  --data-urlencode grant_type="$EXCHANGE" \
  --data-urlencode subject_token="$TOKEN" \
  --data-urlencode subject_token_type="$JWT_TYPE" \
  --data-urlencode actor_token="$ACTOR" \
  --data-urlencode actor_token_type="$JWT_TYPE" \
  --data-urlencode actor=helper \
  --data-urlencode scope=db:query | pretty
{
  "error": "invalid_request",
  "code": "actor_token_typ_mismatch",
  "detail": "actor_token_typ_mismatch",
  "error_description": "actor_token_typ_mismatch"
}

== 10. The audit log: both workloads, and the hash chain checks out
$ attenuo audit tail -n 20
#1    2026-12-14T17:30:41.638229986Z  ALLOW attenuo/token.root  wag/wip/db-agent-7 for wag/wip/db-agent-7  reason=token_issued  id=e3efa9b8-043d-4102-9931-fe6d6f4f82a3
#2    2026-12-14T17:30:41.701961522Z  ALLOW db/create_table  wag/wip/db-agent-7 for wag/wip/db-agent-7  reason=policy_allow  id=32c7aefd-40be-47a3-a725-c0477e8f39b2
#3    2026-12-14T17:30:41.708518539Z  tool_result  db/create_table  wag/wip/db-agent-7 for wag/wip/db-agent-7  decision=32c7aefd-40be-47a3-a725-c0477e8f39b2  label=untrusted size=118  id=36ddf469-c2c2-40a6-a6f5-38e47c675200
#4    2026-12-14T17:30:41.722069829Z  DENY  db/drop_database  wag/wip/db-agent-7 for wag/wip/db-agent-7  reason=capability_denied  id=26e4ccb1-0981-4ef5-80bd-6061f48f3b35
#5    2026-12-14T17:30:41.745215205Z  ALLOW attenuo/token.root  wag/wip/report-bot for wag/wip/report-bot  reason=token_issued  id=6b62d047-7474-4923-b338-14dab81aeff9
#6    2026-12-14T17:30:41.791482625Z  DENY  db/create_table  wag/wip/report-bot for wag/wip/report-bot  reason=policy_deny  id=b258ac53-4f9f-4e1d-ac2b-f5d86d6f5018
$ attenuo audit verify
audit chain OK: 6 entries verified
checkpoints: none signed yet

== What reached the database server
  fake-mcp: tools/call create_table {"name":"orders"}
  -> 1 tools/call reached upstream (the create_table of step 4). The denied calls never left attenuo.

== What the WIP served
  GET /demo/wag (sub db-agent-7)
  GET /jwks
  GET /demo/wag (sub report-bot)
  GET /demo/wag (sub db-agent-8)
  GET /demo/wag (sub db-agent-7)
```
