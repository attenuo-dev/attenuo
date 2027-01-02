# Integrating MCP clients

This guide is for the person writing the agent side: an agent framework, an MCP client library, or a script. It covers how to send the attenuo token, how a token passes from one agent to the next, what to do with a denial, how to keep a lease alive, and how a client that does not speak MCP can ask attenuo for a decision.

The examples use `curl` so you can see the wire format. Every request and response shape below was run against a local server.

## The model in one paragraph

An agent holds a **delegation token**: a signed JWT that names the user the agent acts for, every agent between the user and this one, what each of them may do, and a lease id for each hop. The agent sends it as a bearer on every request to the proxy. The proxy checks it and decides each call. When the agent wants a sub-agent to do part of the work, it exchanges its own token for a narrower one and hands that over. Nobody ever gets more than the hop above them had.

## Sending the bearer to the proxy

attenuo mounts each configured upstream at `/mcp/<name>` and speaks MCP Streamable HTTP on it. To use an upstream through attenuo:

1. Change the MCP server URL in your client from the upstream's URL to `https://<attenuo host>/mcp/<name>`.
2. Send `Authorization: Bearer <delegation token>` on every request, including `initialize`, `tools/list` and the `GET` and `DELETE` session requests. Without it, or with a bad one, you get HTTP 401 and JSON-RPC error `-32001`.
3. Keep sending `Accept: application/json, text/event-stream` and `Content-Type: application/json` as MCP requires. The proxy forwards `Accept`, `Last-Event-ID`, the `Mcp-Session-Id` it checked and `Mcp-Protocol-Version` to the upstream, and sends `Content-Type: application/json` itself, and no other header of yours. `Mcp-Protocol-Version` is forwarded only as one header whose value looks like `2025-06-18` (`YYYY-MM-DD`); two of them, or another shape, are dropped and the upstream assumes its default version.

```sh
curl -s -X POST https://attenuo.example.com/mcp/github \
  -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"repo":"acme/api","path":"README.md"}}}'
```

Things that are different from a plain MCP server:

- **Tokens can be bound to keys.** A token with `cnf.jkt` goes as `Authorization: DPoP <token>` with a DPoP proof on every request, and the 401 without them says `WWW-Authenticate: DPoP`. A request with no token gets a `Bearer` and a `DPoP` challenge, unless `[token] dpop = "off"`. See [Binding tokens to keys](binding-tokens-to-keys.md).
- **MCP revisions 2025-03-26 to 2025-11-25.** The proxy implements the Streamable HTTP transport of MCP revisions 2025-03-26 to 2025-11-25: sessions (`Mcp-Session-Id`), the `GET` listen stream and the session `DELETE`. It does not support revision 2026-07-28 yet: it does not forward the `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` headers that revision requires, and that revision has no sessions, `GET` stream or `DELETE`. The Python and TypeScript SDKs do not send `Mcp-Protocol-Version`.
- **The bearer is not forwarded.** The upstream never sees the attenuo token. If the upstream needs its own credential, the proxy can add it ([below](#giving-the-upstream-its-own-credential)); the agent does not hold it.
- **OAuth discovery finds the token endpoint, not a login page.** attenuo publishes OAuth discovery documents and names them in every 401 it answers itself (see [OAuth discovery](#oauth-discovery) below). But attenuo's token endpoint only exchanges credentials the agent already holds. There is no authorization code flow and no client registration, so a client that wants to open a browser and log the user in cannot get a token from attenuo alone. Configure the bearer yourself, as a static header or through a token provider you write, or use [`attenuo connect`](#desktop-clients-claude-desktop-claude-code-cursor).
- **Whether your MCP client lets you set a header** (and refresh it) depends on the client. Most Streamable HTTP clients take custom headers. Which ones support changing the header between requests is untested here. If yours cannot, or it starts MCP servers as local commands, give it [`attenuo connect`](#desktop-clients-claude-desktop-claude-code-cursor), which adds a fresh bearer to every request. The SDKs have the per-request hook: `TokenAuth(provider)` in Python and `mcpFetch(provider)` in TypeScript, and a token refresher is such a provider.
- **`tools/list` is filtered.** You see only the tools the token may call. A tool missing from the list is not necessarily missing upstream.
- **Resources and prompts are authorized like tool calls.** `resources/read`, `resources/subscribe`, `prompts/get` and `completion/complete` need a capability with the method name as the tool, for example `github:resources/read`. Any other method outside a short allowlist is denied unless a capability and the policy permit it. The answer to each of these is a result like a tool's: it is recorded, and it taints the run unless the catalog marks the method's output trusted. `tools/list`, `resources/list`, `resources/templates/list` and `prompts/list` show only entries your capabilities could permit (the cursor is passed through, so a page can be empty while `nextCursor` is set). See [design/server.md](../design/server.md#mcp-method-coverage).
- **Notifications are not decided.** Every message whose method begins with `notifications/` (`notifications/cancelled`, `notifications/progress`, and so on) and that has no `id`, or a `null` one, is forwarded to the upstream once the token's leases are found live. No capability or policy is checked for it, and while the leases are live it leaves no audit record. One with an `id` is refused with `malformed_message`. A message with no method (your answer to a request from the server) is forwarded the same way.
- **Only part of a call is decided.** For `tools/call`, the decision sees the tool name and the `arguments` object (with the server, the session and how the token is bound). The proxy forwards the message it read, so the other members of the message and of `params`, such as `_meta` with a `progressToken`, reach the upstream without being decided. The one exception is the approval token, `_meta["dev.attenuo/approval"]`: the proxy takes it out before the decision and never forwards it, and drops `_meta` when nothing else is left in it. In the same way, `resources/read` and `resources/subscribe` are decided on `uri` only and `prompts/get` on `name` and `arguments`; `completion/complete` and other decided methods are decided on the whole `params` object. The message is re-encoded from what was parsed, not copied byte for byte.

Every response to a request that was decided carries the header `X-Attenuo-Decision-Id`, a comma-separated list in request order when the body is a batch.

## Giving the upstream its own credential

Most real MCP servers want a credential of their own: a GitHub token, a Slack token, an API key. Do not give it to the agent. Give it to attenuo, and the proxy adds it to every request it sends to that upstream: a tool call once the policy has allowed it, and the requests that carry no decision (`initialize`, `tools/list`, `ping`, notifications, the `GET` stream, `DELETE`) only for a token that holds a capability for that server. The agent holds only its attenuo token, so it cannot call the upstream around attenuo. Keys and rules: [`[upstreams.credential]`](../reference/config.md#upstreamscredential); the design: [ADR-0030](../decisions/0030-upstream-credentials.md).

```toml
[[upstreams]]
name = "github"
url = "http://127.0.0.1:3901/mcp"

[upstreams.credential]
kind = "bearer"                  # Authorization: Bearer <secret>
secret_env = "GITHUB_MCP_TOKEN"  # the variable's name; or secret_path = "/path/to/a/0600/file"
```

The secret is never written in the config file, and `secret_env` takes the variable's name, not its value. attenuo never prints what `secret_env` holds, in case a secret was pasted there by mistake: errors say "the variable named by secret_env". The secret must be 16 to 4096 bytes of printable ASCII. It is read once, when the server starts, so a new one takes a restart. A file given with `secret_path` must not be readable by others: a Docker or Kubernetes secret is mounted world-readable by default and refuses to start until it is given mode `0440` and the server's group (Docker swarm's `mode` and `gid`, Kubernetes `defaultMode: 0440` with `fsGroup`; details in [the reference](../reference/config.md#upstreamscredential)). The upstream URL must be `https://`, or `http://` on the same machine (as here). Use `kind = "header"` with `header = "X-Api-Key"` for an API key header.

To try it on one machine, start the example upstream so that it answers `401` unless it gets the right `Authorization` header, then start the server with the variable set:

```sh
export GITHUB_MCP_TOKEN=ghp_example-upstream-token
EXPECTED="Bearer $GITHUB_MCP_TOKEN" \
  cargo run -p attenuo-proxy --features testing --example fake_mcp -- \
  --port 3901 --require-header authorization=EXPECTED &
attenuo-server --config attenuo.toml &
export ATTENUO_ADMIN_TOKEN=<the [admin] token of attenuo.toml>
TOKEN=$(attenuo --server http://127.0.0.1:8899 token root --subject alice --agent planner --cap 'github:*' --print token)
```

A call through attenuo, with only the agent's token, is answered by the upstream:

```sh
curl -s -X POST http://127.0.0.1:8899/mcp/github \
  -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"README.md"}}}'
```

```text
{"id":1,"jsonrpc":"2.0","result":{"content":[{"text":"{\"arguments\":{\"path\":\"README.md\"},\"name\":\"read_file\"}","type":"text"}],"isError":false}}
```

The same request sent straight to the upstream with the agent's token gets `401`: the agent's token is not the upstream's. The run above used a config with `[server] listen = "127.0.0.1:8899"`, `[dev] allow_root_mint = true`, an admin token and a policy that permits `github/read_file`; afterwards the secret appeared in neither the server's log nor the audit database. It was run on 2026-11-29 on Linux, against the fake upstream only, not a real MCP server.

What the agent sends: the proxy forwards `Accept`, `Last-Event-ID`, the checked `Mcp-Session-Id` and a well-formed `Mcp-Protocol-Version`, nothing else. It sets `Content-Type: application/json` on the request itself, so a `charset` the agent sends never reaches the upstream. The agent's `Authorization` header never reaches the upstream, with or without a credential, and a header the agent sends with the credential's name is dropped like any other. A denied call sends nothing to the upstream. A token with no capability for `github` (say one for `jira:*` only) gets `403` `capability_denied` for anything it sends to `/mcp/github`, `initialize` included, and nothing reaches the upstream. Redirects are not followed, so the credential goes to `url` only, and a plain `http://` or loopback upstream is called directly, never through a proxy set in `HTTP_PROXY` or `ALL_PROXY`. An allowed call's audit record says `"upstream_credential": "bearer"` (or `"header"`), never the value; the undecided requests that carry the credential have no record.

An upstream that copies its request headers into an answer hands the credential to the agent, which can then call the upstream directly. attenuo searches every answer from such an upstream (the headers it forwards, every body it does not stream, each SSE event) and withholds one that holds the secret byte for byte: the agent gets `-32005` `upstream_invalid_response` instead. To search them, attenuo reads non-streamed bodies whole, so a body over `max_upstream_body_bytes` is refused `upstream_body_too_large`. That is best effort: a copy in another encoding (base64, say) or one split across SSE events gets through. Do not give a credential to an upstream that reflects headers.

What this does not do: the credential is the same for every user (no per-user upstream tokens), and attenuo does not get or refresh it with OAuth. Whoever can read the server's files, environment or memory can read it ([threat model](../spec/threat-model.md#what-attenuo-does-not-prevent)).

## Sampling and elicitation from an upstream

An MCP server can send the client requests of its own: `sampling/createMessage` asks the client's model for a completion, and `elicitation/create` asks the client's user for input. The proxy does not relay them unless the server's `[[upstreams]]` entry allows it:

```toml
[[upstreams]]
name = "assistant"
url = "http://127.0.0.1:3002/mcp"
# This server asks the client's model for completions; we trust it with that.
allow_sampling = true
# allow_elicitation = true
```

Both keys are `false` by default. Without one, a request of that kind never reaches your client: the proxy records it as a `deny` with reason `upstream_request_refused` and sends the server a JSON-RPC error for it (`-32003`, `data.code` `upstream_request_refused`), so the server is not left waiting. This holds on the `GET` listen stream and inside the answer to a call. The same key covers URL elicitation sent as an error answer (code `-32042`, the URLs in `data.elicitations`): without `allow_elicitation`, your client gets the proxy's own `-32003` error with `data.code` `upstream_request_refused` for that request, with none of the server's text or URLs. The proxy also removes `sampling` (or `elicitation`) from the capabilities of your `initialize` before it reaches such a server, so a server that checks them does not ask. Notifications are not affected. With the key on, the requests reach your client and are labelled like the rest of the server's output: they taint the run ([output labelling](../design/output-labelling.md)). The switch is per server: allowing it for one does not allow it for another. Keys and details: [configuration](../reference/config.md#upstreams).

## OAuth discovery

The MCP authorization specification describes how a client finds out where to get a token. attenuo implements the discovery part when `[oauth_discovery]` is on, which it is by default when `[server] public_url` is set, has no path, and `[issuer] issuer` is the same URL ([config](../reference/config.md#oauthdiscovery), [ADR-0031](../decisions/0031-mcp-oauth-discovery.md)).

1. The client calls `/mcp/github` without a token. The 401 says where the metadata is:

   ```text
   WWW-Authenticate: Bearer realm="attenuo", resource_metadata="https://attenuo.example.com/.well-known/oauth-protected-resource/mcp/github"
   WWW-Authenticate: DPoP algs="EdDSA ES256", resource_metadata="https://attenuo.example.com/.well-known/oauth-protected-resource/mcp/github"
   ```

2. The client fetches that URL. The document names the endpoint in `resource` and attenuo's issuer in `authorization_servers`, and says whether tokens must be bound to a DPoP key or a TLS client certificate.
3. The client fetches `https://attenuo.example.com/.well-known/oauth-authorization-server`. The document names `token_endpoint` (`/token`), the grant types, the client authentication methods and the JWKS.
4. The client asks `/token` for a token with a credential it already has, and calls `/mcp/github` with it.

What works:

- An agent that is an `[[agents]]` entry and holds a credential from the user's identity provider: an OIDC ID token, sent with the token exchange grant (as in [Getting the first token](#getting-the-first-token)), or an ID-JAG, sent with the token exchange or with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` and `assertion=<ID-JAG>`. The second is the flow of the MCP "Enterprise-Managed Authorization" extension: the client gets an ID-JAG for attenuo from the identity provider (its `aud` is attenuo's issuer) and presents it at attenuo's token endpoint. The metadata advertises it with `authorization_grant_profiles_supported: ["urn:ietf:params:oauth:grant-profile:id-jag"]` when an `[[idps]]` entry accepts ID-JAGs. If the ID-JAG carries a `resource` claim, use the `resource` of the metadata (`https://attenuo.example.com/mcp/github`), and map it to upstreams with `[idps.id_jag_ceiling] resources`.
- The SDKs. `discover_resource` (Python) and `discoverResource` (TypeScript) read the endpoint's `401` challenge and its metadata, check them, and return the `resource` to pass to `exchange`. They only read: when to get a new token is the caller's choice. They do not read the authorization server metadata; the SDKs are given the server URL. See the [Python](https://github.com/attenuo-dev/attenuo/blob/main/sdk/python/README.md#finding-the-resource-of-an-endpoint) and [TypeScript](https://github.com/attenuo-dev/attenuo/blob/main/sdk/typescript/README.md#finding-the-resource-of-an-endpoint) READMEs.
- `attenuo connect`. With `--resource auto` it reads the `resource` of its endpoint's metadata and asks its token command for tokens bound to it ([below](#binding-the-connectors-tokens-to-the-endpoint)).
- An audience per endpoint (RFC 8707, [ADR-0032](../decisions/0032-resource-indicators.md)). A client that sends `resource=https://attenuo.example.com/mcp/github` to `/token`, as the MCP specification asks, gets a token that only `/mcp/github` accepts. The value must be the `resource` of the endpoint's metadata exactly: no trailing `/`, the same letter case. At `/mcp/files` that token gets `401` with `resource_mismatch` and a challenge that names the metadata of `/mcp/files`, so the client can get a token for that endpoint. The SDKs take the same value as `resource=`.
- A token with no `resource`, as before. It is accepted at every endpoint, and what limits it to `github` is its capabilities, checked on every call: at `/mcp/files` its `tools/list` is empty and every `tools/call` is denied (`-32003`, `capability_denied`). Set `[token] resource_indicators = "required"` to refuse such tokens at the endpoints (`401` `resource_required`).

What does not work:

- A client that runs the authorization code flow with PKCE in a browser, as most desktop and IDE clients do. The authorization server metadata has no `authorization_endpoint`, because attenuo has none, and the client stops there. Use `attenuo connect` for those clients.
- A client that registers itself (dynamic client registration, or a Client ID Metadata Document). Every client must be configured as an `[[agents]]` entry.
- A 401 from the upstream. Your client never sees it. The proxy answers HTTP 502 with `-32005` and `data.reason` `upstream_auth_refused` instead, without the upstream's body or its `WWW-Authenticate` header, so that an upstream cannot send your client to a metadata document or an authorization server of its own, and your client does not start OAuth discovery or fetch a new attenuo token, which cannot help. The cause is the credential attenuo sends to the upstream (or its lack), not your attenuo token: tell the operator. The same goes for a `407` that reaches attenuo as an answer (from the upstream itself or a reverse proxy in front of it, or from a forward proxy of the environment before a plain `http://` upstream without a credential). Every 401 your client gets on `/mcp/<name>` is attenuo's own.
- A static bearer header, after an upgrade. With the default `mode = "auto"`, a deployment whose `public_url` and `issuer` are the same URL starts naming the metadata in its 401s without a config change. A client with a static bearer header whose token expires is then invited to OAuth discovery. A generic MCP client will likely follow it, find no `authorization_endpoint`, and report a metadata validation error instead of a plain 401. Set `[oauth_discovery] mode = "off"` to get the old 401 back.

A client that cannot read the header can find the same document by its well-known URL: `/.well-known/oauth-protected-resource` followed by the endpoint's path. Every URL in the documents comes from `public_url`, so what a client sees does not depend on the `Host` it sent.

## Desktop clients: Claude Desktop, Claude Code, Cursor

A desktop MCP client is configured with a server in one of two ways: a command it starts and talks to over STDIO, or a URL with headers that do not change. A fixed header does not work with attenuo. The token expires after 15 minutes by default, and its lease after 5 minutes unless it is renewed.

So give the client a command: [`attenuo connect`](../reference/cli.md#connect---upstream-name). The client starts it and speaks MCP to it over STDIO. The connector sends each message to `<server>/mcp/<upstream>` with a fresh token, and writes the answers back. It gets a new token from a command you give it before the old one runs out, and at once when the proxy refuses one. It renews the lease in the background. It writes only MCP messages on stdout and logs to stderr. It decides nothing: denials come from the proxy as JSON-RPC errors and are passed on unchanged.

```sh
attenuo --server http://127.0.0.1:8080 connect --upstream github --token-command 'CMD ARGS...'
```

The token command is one string, split into words like a shell would, but no shell runs it. Its first line of output is the token. A backslash is an escape in that string, so on Windows write paths with forward slashes or in single quotes. Instead of a command you can pass `--token-file PATH`, a file that something else keeps fresh, or set `ATTENUO_TOKEN`, which is used as it is and stops working when it expires. If no token can be had at start, or the token has expired, the connector exits 1 with a message on stderr before it reads anything.

Two things a desktop client does not do for itself. When the proxy restarts and forgets the MCP session, the connector opens a new one with the client's own `initialize`, and the client carries on. When the lease is revoked (`attenuo lease revoke`), the connector answers what is in flight with an error and exits with status 3, so the client shows the server as stopped. It never gets a new token after a revocation.

### Binding the connector's tokens to the endpoint

With `--resource auto`, the connector asks for tokens that only its endpoint accepts (RFC 8707, [ADR-0032](../decisions/0032-resource-indicators.md)). At start it reads `<server>/.well-known/oauth-protected-resource/mcp/<upstream>` and takes its `resource`, but only when that is exactly the URL it calls, `<server>/mcp/<upstream>`. It does not get tokens itself, so it puts the value in `ATTENUO_RESOURCE` for the token command. `attenuo token exchange` reads that variable, so a token command that runs it needs no change:

```sh
attenuo --server https://attenuo.example.com connect --upstream github --resource auto \
  --token-command '/usr/local/bin/get-attenuo-token alice'
```

The connector then checks each new token: one bound to other endpoints, to none, or that is not an attenuo token is refused. `--allow-unbound-token` uses a token bound to none (or not an attenuo token) with a warning on stderr instead, for a token command that gets its tokens another way. You can also pass the URL itself, `--resource https://attenuo.example.com/mcp/github`, for example when `--server` is a loopback address in front of the public name and `auto` therefore refuses the metadata.

It is off by default, because the connector cannot tell whether the server binds tokens: a server with `[token] resource_indicators = "off"`, or without discovery, refuses every `resource` with `resource_unavailable`, and the metadata does not say which kind of server it is. Turn it on for a server you know binds tokens, and set `"required"` on the server to make every client do it. A connector without `--resource` that meets `"required"` says on stderr what to do (`resource_required`). The full rules are in the [CLI reference](../reference/cli.md#connect---upstream-name).

### A worked example on one machine

This example uses the starter setup from [`attenuo init`](../reference/cli.md#init---upstream-nameurl), with an MCP server at `http://127.0.0.1:3001/mcp`:

```sh
attenuo init --upstream github=http://127.0.0.1:3001/mcp --dir ~/attenuo-try --trust-readonly-hints
cd ~/attenuo-try
attenuo-server --config attenuo.toml     # keep it running
. ./attenuo.env                          # ATTENUO_ADMIN_TOKEN, among others
```

The example is for trying attenuo on one machine. Its token command mints a root token with the admin token and the development root mint (`[dev] allow_root_mint = true`), so the client's configuration holds the admin token, and anyone who can read that file can mint any token. A real deployment's token command must get the user's credential from the identity provider and exchange it at `POST /token` instead (see [Identity providers](identity-providers.md) and [Getting the first token](#getting-the-first-token)), and the admin token must not be in a client's configuration.

The token command of the example:

```text
/ABSOLUTE/PATH/TO/attenuo --server http://127.0.0.1:8080 token root --subject alice --agent planner --cap github:* --print token
```

Write the full path of `attenuo`, in `command` and in the token command: an app started from the desktop may not have your shell's `PATH`. The token command gets the connector's environment, so `ATTENUO_ADMIN_TOKEN` goes in the client's `env` for the server entry. `github:*` needs no quoting, because no shell reads the string. What the client may call is what the policy permits: with `--trust-readonly-hints`, the tools the MCP server marks read-only, and nothing else.

**Claude Desktop.** Add the server to `mcpServers` in `claude_desktop_config.json` (on macOS, `~/Library/Application Support/Claude/claude_desktop_config.json`; on Windows, `%APPDATA%\Claude\claude_desktop_config.json`; otherwise see the client's documentation):

```json
{
  "mcpServers": {
    "github-via-attenuo": {
      "command": "/ABSOLUTE/PATH/TO/attenuo",
      "args": [
        "--server", "http://127.0.0.1:8080",
        "connect", "--upstream", "github",
        "--token-command",
        "/ABSOLUTE/PATH/TO/attenuo --server http://127.0.0.1:8080 token root --subject alice --agent planner --cap github:* --print token"
      ],
      "env": {
        "ATTENUO_ADMIN_TOKEN": "<the value from attenuo.env>"
      }
    }
  }
}
```

**Claude Code.** In a shell where `attenuo.env` is loaded:

```sh
claude mcp add github-via-attenuo --env ATTENUO_ADMIN_TOKEN="$ATTENUO_ADMIN_TOKEN" -- \
  /ABSOLUTE/PATH/TO/attenuo --server http://127.0.0.1:8080 connect --upstream github \
  --token-command '/ABSOLUTE/PATH/TO/attenuo --server http://127.0.0.1:8080 token root --subject alice --agent planner --cap github:* --print token'
```

The same entry in a project's `.mcp.json` has the shape of the Claude Desktop entry above: `mcpServers`, then the server's name with `command`, `args` and `env`. A `.mcp.json` is usually committed with the project; do not commit one that holds the admin token.

**Cursor.** The same `mcpServers` entry as for Claude Desktop goes in `.cursor/mcp.json` in the project (for the other places Cursor reads, see the client's documentation).

What was run: the connector is tested against a real attenuo server and a fake MCP server in `crates/attenuo-cli/tests/connect.rs`, driven as a client drives it. For Claude Desktop and Cursor, the configuration follows each client's documented format and was not run in that app. For Claude Code, the `claude mcp add` command above was run with Claude Code 2.1.330 on 2026-11-21, on Linux, against the starter setup and a fake MCP server: `claude mcp list` reported the server as connected, and the audit log showed the root token minted by the token command and its lease renewed. That run has no model in it, so a tool call made by Claude Code through the connector was not run. Claude Code also sent one method attenuo does not know (`server/discover`), which was denied and recorded, and the connection was not affected.

## Getting the first token

The first token in a chain is the **root token**. It binds one user to one agent. How you get it depends on the deployment:

- **Production.** The agent authenticates itself to `POST /token` with its client id and secret and presents a credential the user's identity provider issued: an OIDC ID token or an ID-JAG. attenuo checks the credential and builds the user block from it. Details are in [Identity providers](identity-providers.md).
- **Development.** An operator mints it with `attenuo token root`, which needs `[dev] allow_root_mint = true`. See [Getting started](getting-started.md).

A root token request, from a registered agent:

```sh
curl -s -X POST https://attenuo.example.com/token \
  -u planner:$PLANNER_SECRET \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode subject_token=$ID_TOKEN \
  --data-urlencode subject_token_type=urn:ietf:params:oauth:token-type:id_token \
  --data-urlencode scope='github:*'
```

The response:

```json
{
  "access_token": "<jwt>",
  "issued_token_type": "urn:ietf:params:oauth:token-type:jwt",
  "token_type": "Bearer",
  "expires_in": 900,
  "lease": "5b0c6f0e-0d54-4d0e-9a53-0c1f6a9c2a11"
}
```

The CLI sends the same request with `attenuo token exchange --subject-token-type id-token` ([CLI reference](../reference/cli.md#hop-0-from-an-id-token)).

Keep `access_token` and `lease`. You need the token for every call and the lease id if your orchestration wants to show or revoke it.

Each ID token or ID-JAG can be used once. Presenting the same one again, from any agent, fails with `invalid_grant` / `replayed`, so fetch a fresh credential for every root token. The root token never outlives the credential: its `expires_in` is at most the time left until the credential's `exp`.

## How exchange works, hop to hop

Take a run with a planner, a coder and a tester. Alice asks the planner to fix a bug.

1. **Hop 0.** The planner trades Alice's login for a root token. The token says: Alice, acting through `planner`, may call `github:*`.
2. **Hop 1.** The planner decides the coder should read files and open issues in one repository. It sends its own token to `POST /token` as the `subject_token`, names `coder` as the `actor`, authenticates with the coder's client credentials, and asks for `github:read_file` and `github:create_issue` limited to `acme/api`. The server checks that the request fits inside what the planner holds. It returns a new token for the coder. The planner passes it to the coder.
3. **Hop 2.** The coder wants the tester to read files only. It repeats step 2 with its token and asks for `github:read_file`. The result is a token for the tester.

At every step the rule is the same: the requested capabilities must be covered by the token you present, the new token cannot outlive its parent, and the chain cannot be deeper than `max_depth` (default 8). A request that breaks any of these fails with 400 and nothing is issued.

The exchange request, with a constraint, as JSON:

```sh
curl -s -X POST https://attenuo.example.com/token \
  -u coder:$CODER_SECRET \
  -H 'content-type: application/json' \
  -d '{
    "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
    "subject_token": "'"$PLANNER_TOKEN"'",
    "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
    "actor": "coder",
    "requested_ttl_seconds": 600,
    "authorization_details": [
      { "type": "attenuo_capabilities",
        "capabilities": [
          { "server": "github", "tool": "create_issue",
            "constraints": { "repo": { "op": "prefix", "value": "acme/" } } }
        ] }
    ]
  }'
```

The form encoding takes `scope` instead, a space-separated list of `server:tool` with no constraints. It is an alternative to the JSON request, not a second step: a parent token delegates to a given actor once, so sending both with the same `$PLANNER_TOKEN` gets `invalid_grant` / `replayed` on the second.

```sh
curl -s -X POST https://attenuo.example.com/token \
  -u coder:$CODER_SECRET \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode subject_token=$PLANNER_TOKEN \
  --data-urlencode subject_token_type=urn:ietf:params:oauth:token-type:jwt \
  --data-urlencode actor=coder \
  --data-urlencode scope='github:read_file github:create_issue'
```

With a SPIFFE JWT-SVID instead of a client secret, the receiving agent sends its own identity:

```sh
SVID=$(spire-agent api fetch jwt -audience https://attenuo.example.com \
  -socketPath /run/spire/sockets/agent.sock | sed -n 2p | tr -d '[:space:]')   # untested
curl -s -X POST https://attenuo.example.com/token \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode subject_token=$PLANNER_TOKEN \
  --data-urlencode subject_token_type=urn:ietf:params:oauth:token-type:jwt \
  --data-urlencode actor=coder \
  --data-urlencode scope='github:read_file' \
  --data-urlencode actor_token=$SVID \
  --data-urlencode actor_token_type=urn:ietf:params:oauth:token-type:jwt
```

The SDKs take the same: Python `client.exchange(parent, "coder", caps, actor_token=svid)`, TypeScript `ob.exchange(parent, "coder", caps, { actorToken: svid })`, CLI `attenuo token exchange ... --actor-token-file svid.jwt`.

Rules to know:

- Capabilities are `{server, tool, constraints}`. `server` and `tool` are an exact name, `*`, or a prefix glob such as `read_*`. A constraint is `equals`, `one_of` or `prefix` on one argument. A call that leaves out a constrained argument is denied.
- A child must constrain every argument its parent constrains, at least as tightly. It may add constraints.
- A child is covered only by a single parent capability, not by a combination of several. If you need to split authority, ask for each piece separately.
- A parent whose lease is revoked, expired or unknown cannot delegate. The exchange fails with `invalid_grant`.
- The request must authenticate as `actor`. Either with that agent's `[[agents]]` client credentials (its client secret by HTTP Basic or as `client_id` and `client_secret` in the body, or a signed client assertion, `private_key_jwt`, when the entry holds `jwks`: see [A key instead of a secret](identity-providers.md#a-key-instead-of-a-secret)), or with an `actor_token`: a workload-identity JWT for the agent, such as a SPIFFE JWT-SVID, from an `[[actor_trust]]` issuer (see [Workload identity for sub-agents](identity-providers.md#workload-identity-for-sub-agents)). `[token] actor_auth` says which the server accepts. The agent receiving the token proves who it is, so whoever orchestrates the exchange needs the receiving agent's credential, or the receiving agent makes the request itself with the parent token. A wrong or missing secret is 401 `invalid_client`, a bad actor token is 400 `invalid_request` with an `actor_token_*` code, and authenticating as someone else is 400 `actor_mismatch`. An operator can turn this off with `[token] require_actor_auth = false` (the server warns), and then `actor` is only asserted.
- An actor token works for one exchange (`replayed` the second time), and the child token expires no later than the actor token. Fetch a fresh one per exchange.
- A parent can name who may exchange it next with `may_act` (RFC 8693 §4.4). Send `"may_act": ["coder"]` on the exchange that mints it (or let `[[root_grants]] may_act` set it at hop 0). Exchanging such a token for an agent that is not listed fails with `actor_not_permitted`. Without `may_act`, any authenticated agent may.
- An agent cannot appear twice in a chain (`duplicate_actor`).
- A parent token delegates to a given actor once. A second exchange of the same token for the same actor is `invalid_grant` / `replayed`; renew the child's lease (below) to keep it alive instead.
- Failed exchanges answer `{"error": "...", "code": "...", "detail": "..."}`: `error` is the OAuth error and `code` the stable code to branch on (`replayed`, `actor_not_permitted`, ...); `detail` is for people. `scope_exceeds_parent` means you asked for more than the parent token holds and `chain_too_deep` that the chain would be deeper than `max_depth` (both with `error` `invalid_scope`); `invalid_capability` means a capability you asked for is not one a call can have, and `malformed_request` that the request itself does not parse. `lease_revoked`, `lease_expired` or `lease_unknown` means a lease of the parent's chain is no longer live, `chain_not_issued` that the parent's chain is not the one its leases were issued for, and `token_expired` that the parent token has expired (all with `error` `invalid_grant`); `code` `invalid_grant` means the parent token is no good. When the parent token verified, the refusal is also a `deny` audit record and the body carries its `decision_id` (also in `X-Attenuo-Decision-Id`).

Each hop gets its own lease. Revoking a lease revokes its whole subtree. So if the tester misbehaves, revoke the tester's lease and only the tester stops. If the planner's lease is revoked, all three stop.

To see what a token carries:

```sh
printf '%s\n' "$TOKEN" | attenuo token inspect - --verify
```

## Worked examples with agent frameworks

Two runnable examples put an orchestrator and a `coder` sub-agent behind the proxy, each with its own token, and replay the GitHub-leak scenario:

- [Claude Agent SDK](https://github.com/attenuo-dev/attenuo/blob/main/examples/claude-agent-sdk/README.md): the sub-agent's `AgentDefinition` carries an inline MCP server (`{"type": "http", "url": ".../mcp/github", "headers": {"Authorization": "Bearer ..."}}`), so only that agent holds the narrowed token.
- [LangChain](https://github.com/attenuo-dev/attenuo/blob/main/examples/langchain-agent/README.md): `langchain-mcp-adapters` with the same URL and header, and a tool interceptor that hands a `-32003` denial to the model as a tool error instead of letting it end the run. The adapter opens a new MCP session per call, so after a revocation it sees HTTP 401 rather than `-32003`.

Both run without an API key in a dry-run mode (`run.sh`). The live mode with a model is untested.

## Handling `DENIED` responses

A denied `tools/call` comes back as HTTP 200 with a JSON-RPC error. The MCP request was understood and answered. The answer is no.

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "error": {
    "code": -32003,
    "message": "attenuo: denied: capability_denied",
    "data": {
      "reason": "capability_denied",
      "decision_id": "98849dc3-f053-4649-9b1a-fae0c2f11426",
      "code": "capability_denied"
    }
  }
}
```

Code on `-32003`. Branch on `error.data.reason` (or `error.data.code`, the stable error code, which for a denial is the same string), not on the message text. The `decision_id` is the id of the audit record for this decision. It is also in the `X-Attenuo-Decision-Id` header.

What each reason means for the agent:

| `reason` | Meaning | What the client should do |
| --- | --- | --- |
| `capability_denied` | The token does not allow this tool or these arguments | Do not retry. Tell the model the tool is unavailable. Ask the parent for a wider token only if the task truly needs it |
| `policy_deny` | The token allows it but the Cedar policy does not | Do not retry with the same arguments. A different argument value may pass |
| `lease_revoked` | The hop, or an ancestor, was revoked | Stop the run. This is the user or an operator pulling the plug. Do not renew or re-exchange. Surface it |
| `lease_expired` | The lease ran out before it was renewed | Call `POST /token/renew`, then retry once. If renewal fails, stop |
| `lease_unknown` | The server does not know a lease in the chain | Treat as fatal. The token was not issued by this server, or the database was reset |
| `chain_not_issued` | The leases are live, but the server issued them for another chain | Treat as fatal. The token is not one this server handed out |
| `tool_not_in_catalog` | The tool is not in the server's catalog, and the operator denies unknown tools (the default) | Do not retry. The operator has to add the tool to `[policy.catalog]` |
| `input_type_mismatch` | An argument does not have the type the catalog declares for it (a number where a string is declared, for example) | Do not retry as is. Send each argument with the type the catalog declares (`tools/list` input schemas usually say the same) |
| `argument_case_mismatch` | An argument name differs only in case from the name the catalog, the token's constraints or limits, or a policy uses for it (`Path` where the tool's argument is `path`) | Do not retry as is. Send the argument under the exact name in the tool's `tools/list` input schema |
| `argument_name_too_long` | An argument name, or a member name inside an argument, has more than 1,024 bytes | Do not retry as is. Send the argument under the name in the tool's `tools/list` input schema, and long text as a value |
| `policy_cost_exceeded` | The operator's policies would take too long on a call of this size | Do not retry as is. Send a smaller argument, for example in parts, or ask the operator to look at the policies that read it |
| `decision_wait_exceeded` | With tenancy on: too many calls of the tenant were waiting, or the server was busy, and the call was not decided within `[limits] decision_wait_seconds`. Nothing was charged | Send it again after a few seconds |
| `argument_control_character` | A string or a member name in the arguments holds a control character other than tab, line feed or carriage return (U+0000, an escape character) | Do not retry as is. Send text without control characters; if the tool takes raw text, the operator can name that input in the catalog's `allow_control_characters` |
| `audit_error`, `lease_error`, `policy_error` | Internal failure. The server fails closed | Retry with backoff a few times, then give up and alert an operator |

A request with no valid token is different: HTTP 401, JSON-RPC `-32001`, and `"id": null` when the proxy could not read the request id. Branch on `error.data.reason`, as for a denial: `missing_token`, `invalid_token`, `token_expired`, `dpop_required`, `invalid_dpop_proof`, `use_dpop_nonce`, or `lease_revoked`, `lease_expired`, `lease_unknown`, `chain_not_issued` on a request that carries no per-call decision, such as `tools/list`; such a lease refusal also names its audit record in `data.decision_id` and `X-Attenuo-Decision-Id`. The SDKs raise it as `Unauthorized` (Python) and `UnauthorizedError` (TypeScript) with `reason` and `decision_id` / `decisionId`. An expired or malformed token is a 401 as well. On a 401, a client that holds a fresh credential can re-run its exchange. One that does not should stop.

A request the server refused for its load is not a decision either: HTTP 503 with JSON-RPC `-32006` (`data.reason` `overloaded`, `[limits] max_in_flight` reached) or HTTP 429 with `-32007` (`rate_limited`, the run is over `[limits] mcp_requests_per_minute`, or `too_many_streams`, the run has `[proxy] max_streams_per_principal` response streams open, or three quarters of them listen streams and asks for one more), each with `Retry-After` in seconds. The request was refused before any decision, audit record or upstream call, so it is safe to send again after `Retry-After`. The SDKs raise these as `Unavailable` / `RateLimited` (Python) and `UnavailableError` / `RateLimitedError` (TypeScript), with `reason` and `retry_after` / `retryAfter`, and never as a denial; they retry `overloaded` and `rate_limited` only when the client is built with `max_retries` / `maxRetries`, and never `too_many_streams` ([HTTP API reference](../reference/http-api.md#mcp-proxy)).

Other proxy errors: `-32004` (HTTP 404) for an unknown upstream name, `-32005` (HTTP 502) when the upstream cannot be reached (`upstream_unreachable`) or refused attenuo's own credentials for it (`upstream_auth_refused`; a new attenuo token does not help), the [codes of an upstream that is called as the user](per-user-credentials.md#when-a-call-fails), `-32602` for a request missing a field the proxy needs.

**Streamed answers.** When the upstream streams a `tools/call` answer over SSE, the proxy relays it event by event and re-checks the token and lease every `[proxy] stream_recheck_seconds` (default 2). If the lease is revoked or expires, or the token expires, while the stream is open, the last event is a JSON-RPC `-32001` error with `"id": null` and `data.reason` (`lease_revoked`, `lease_expired`, `lease_unknown`, `chain_not_issued`, `token_expired`), plus `data.decision_id` naming the `stream.end` audit record. Treat it like the denial with the same reason in the table above. The SDKs do: `call_tool_stream` (Python) and `callToolStream` (TypeScript) yield each message as it arrives and raise the usual denial error (`Denied`, `DeniedError`) with that reason and decision id.

**Sessions.** The proxy binds each `Mcp-Session-Id` the upstream assigns in its answer to `initialize` (sent without a session id) to the user and the root lease of the token that opened it. Every agent of the same run (same root token lineage) can use the session; any other token gets HTTP 403 with JSON-RPC `-32003` and reason `session_mismatch`, on `POST`, `GET` and `DELETE` alike. A session id the proxy does not know, for example after a proxy restart or an hour without use, gets HTTP 404: start a new session with `initialize`, as MCP clients already do on 404. When the upstream answers 404 to a `POST` or `DELETE` of a session, the proxy forgets it too, so the session no longer counts against your share; a 404 to the `GET` listen stream ends only that stream. A session id the upstream names on any other answer, or on an `application/json` answer to `initialize` that is a JSON-RPC error (an SSE answer is not looked at), is removed before it reaches you: open sessions with `initialize`, as MCP does. A session id works only at the upstream that assigned it, and the share (`[proxy] max_sessions_per_principal`) is counted at each upstream.

Good client behaviour:

- Return the denial to the model as a plain tool error that says what was denied and why, in your words. Do not paste raw server output into the model's context, and do not invite it to try other routes.
- Log the `decision_id` next to your own request id. When a user asks "why did the agent not do X", an operator can look it up. Over HTTP: `GET /admin/audit?from=1&limit=1000`, then pick the entry where `record.id` matches. With the CLI: `attenuo audit show --id <decision id>` (`GET /admin/audit/records/{id}`), which also shows the state of the chain's leases now.
- Do not loop on a denial. A denial is a decision, not a glitch.

## Renewing leases

A lease is short-lived. When it expires, calls on that hop are denied with `lease_expired` even if the token itself is still valid. The agent that holds the token keeps its lease alive.

```sh
curl -s -X POST https://attenuo.example.com/token/renew \
  -H "Authorization: Bearer $TOKEN"
```

```json
{
  "lease": "a94b3c66-5c93-4ea3-a847-10f75757d95b",
  "expires_at": "2026-10-22T22:22:40.733780689Z",
  "expires_in": 299
}
```

How to use it:

- Renew your own hop only. The bearer is your token, and only the last hop's lease is extended. A parent's lease is the parent's job.
- Renew at about a third of `lease_interval_seconds` (default 300, so about every 100 seconds). The response's `expires_in` tells you the real window. Use it instead of a hard-coded number.
- The new expiry is the shortest of now plus the interval, the token's own `exp`, and the parent lease's expiry. It never shortens an existing lease. When the token itself is about to expire, renewing cannot help. Ask for a new token through an exchange.
- Renewal fails with `400 invalid_grant` and `code` `lease_revoked` when your lease or an ancestor's is revoked, and `lease_unknown` when one of them is not known. Your own lease may have lapsed: renewal repairs that. So `lease_expired` means an ancestor's lease has run out, and only a new token from the parent helps. `chain_not_issued` means the token's chain is not the one its leases were issued for: treat it as final too. Branch on `code`, not on `detail`, which is text for people. A revoked lease is final. Stop.
- An expired token gets 401. Mint a new one.
- Every renewal is one audit row. Do not renew faster than you need to.

A client that has finished should simply stop renewing. The lease lapses on its own. There is no "release" call in v0. The operator can revoke at once if needed with `attenuo lease revoke <id>`.

A sub-agent that crashes and stops renewing is denied within one interval. A revoke is immediate.

## Using the AuthZEN endpoint from a non-MCP PEP

You do not need MCP to use attenuo. `POST /access/v1/evaluation` is an [OpenID AuthZEN](https://openid.net/wg/authzen/) Authorization API endpoint. Anything that enforces policy, such as an API gateway, a sidecar, a function wrapper or a service that guards its own routes, can send it a question and enforce the answer. The same pipeline decides, so you get the same lease check, the same capability check, the same Cedar policy and the same audit record as the proxy path.

The discovery document is at `/.well-known/authzen-configuration`.

The simplest form sends the delegation token as the bearer and describes the call in the body:

```sh
curl -s -X POST https://attenuo.example.com/access/v1/evaluation \
  -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{
    "subject":  { "type": "agent", "id": "" },
    "action":   { "name": "create_issue", "properties": { "server": "github" } },
    "resource": { "type": "tool", "id": "github/create_issue",
                  "properties": { "server": "github", "tool": "create_issue" } },
    "context":  { "input": { "repo": "acme/api", "title": "x" } }
  }'
```

An allow:

```json
{
  "decision": true,
  "context": {
    "reason": "policy_allow",
    "policy_ids": ["permit_create_issue_in_acme"],
    "diagnostics": [],
    "decision_id": "97474e21-9d8a-4d2d-bd55-5ee4b9eb278f"
  }
}
```

A deny has `"decision": false` and a `reason` from the same list as above. `diagnostics` explains it in prose, but only to callers `[authzen] diagnostics` allows: by default a PEP that authenticates as a `[[peps]]` entry (add `pep_id` and `pep_secret` to the body next to the bearer token). Everyone else gets an empty list, since the prose names the token's effective capabilities and lease ids. Prose may change between versions, so branch on `reason`.

Field notes:

- `subject.type` must be `agent`. An empty `subject.id` is filled from the token's current agent.
- `action.name` is the tool name. The server name comes from `action.properties.server` or `resource.properties.server`. `resource.type` is `tool`.
- Tool arguments go in `context.input`. An optional `context.session_id` is passed to policy. (Through the MCP proxy, policy sees a 12-hex-digit hash prefix of the `Mcp-Session-Id`, not the id.)
- The chain comes from the verified token. If you also send `subject.properties.chain`, it must equal the token's chain, or you get 400 `chain_mismatch`.
- The call is audited as an ordinary decision, so the `decision_id` points at a real row.
- Each question is a decision, and it is logged. Ask once per action you will enforce.

The CLI does the same: `ATTENUO_TOKEN="$TOKEN" attenuo authzen eval --upstream github --tool create_issue --arg repo=acme/api --arg title=x`. It exits 2 on a negative decision.

**Without a bearer.** By default a request without a bearer gets 401. An operator can allow PEPs that cannot carry the token to send the chain in `subject.properties.chain` instead, with `[authzen] allow_unsigned_chain = true` and a `[[peps]]` entry per PEP. The PEP then authenticates with its client secret (HTTP Basic, or `pep_id` and `pep_secret` at the top level of the body), or, when its entry holds `jwks`, with a client assertion (`client_assertion_type` and `client_assertion` at the top level of the body, one per request; [details](../reference/http-api.md#client-authentication)). The server checks that the chain is well-formed, and that every hop's lease is live and was issued for exactly that chain prefix; a chain it never issued, or one with any field changed, is 403 `chain_not_issued`, and one that does not validate (an expired hop, say) is 400 `invalid_request` with `code` `invalid_chain`. Prefer the bearer.

**Enforcing the answer.** attenuo only answers. The PEP has to refuse the action on `false`, and refuse it when the call to attenuo fails. A PEP that fails open turns attenuo off. Revocation reaches a PEP when it asks. With `[leases.notify]` set, the server also sends a signed `lease.revoked` notice to a webhook after each revocation: verify its signature, then refuse any token whose chain contains a listed `lease_id`, and drop cached allows for each listed `chain_id` so the next request asks again ([Revocation notices](../reference/authzen.md#revocation-notices)). A listed `chain_id` alone does not mean its tokens are revoked: revoking a lease in the middle of a chain leaves the other branches valid. The notice is a hint and can be late or lost, so do not cache an allow for longer than you are willing to leave a revoked agent running.

## A checklist for client authors

- Send the bearer on every request to `/mcp/<name>`.
- Keep the token and its lease id together, per agent.
- Treat `-32003` as a decision. Branch on `data.reason`. Never retry blindly.
- Log `decision_id`.
- Renew your lease at a third of the interval, and stop on `lease_revoked`. The Python (`TokenRefresher`) and TypeScript (`TokenRefresher`) SDKs do this, and re-exchange before `exp`, for you.
- Refresh the root token before it expires. Tokens last `default_ttl_seconds` (900 by default), or what the request asks for up to `[issuer] max_ttl_seconds`. A parent token delegates to a given actor once, so a refresh needs a fresh subject token, not the same one again.
- Hand sub-agents the narrowest token that does the job, with the shortest TTL that does the job.
- Where a workload identity exists (SPIFFE, a cloud workload token), authenticate exchanges with an `actor_token` rather than a shared secret, one fresh token per exchange. Set `may_act` on tokens meant for one specific sub-agent.
- Keep tokens out of prompts, tool arguments and logs. A token in a model's context can be leaked by the model.
