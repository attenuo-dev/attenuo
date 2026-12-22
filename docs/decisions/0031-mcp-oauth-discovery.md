---
status: accepted
date: 2026-12-22
decision-makers: [7Mudit]
consulted: []
informed: []
---

# ADR-0031. OAuth discovery for MCP clients: Protected Resource Metadata per upstream, metadata for attenuo's own token endpoint, on when the config allows it

## Context and Problem Statement

The MCP authorization specification (revision 2026-07-28, "Authorization" and "Authorization Server Discovery") tells a client how to find out where to get a token. The client calls the MCP endpoint without a token. The `401` carries `WWW-Authenticate: Bearer resource_metadata="<url>"` (RFC 9728 §5.1). The client fetches that OAuth 2.0 Protected Resource Metadata document (RFC 9728), takes an issuer from its `authorization_servers`, and fetches that issuer's Authorization Server Metadata (RFC 8414, or OpenID Connect Discovery). The specification says MCP servers MUST implement RFC 9728, and that the document MUST list at least one authorization server. When the `401` names no URL, the client builds the well-known URL from the endpoint: `/.well-known/oauth-protected-resource/<path>` first, then `/.well-known/oauth-protected-resource`.

attenuo's proxy had none of this. A `401` on `/mcp/{server}` said `WWW-Authenticate: Bearer realm="attenuo"` and nothing else, and no metadata was served. A client that follows the specification could not find out where to get a token. This was found to block adoption.

The token endpoint (`POST /token`) is not a full OAuth authorization server. It has no authorization endpoint, so no authorization code flow and no PKCE. It has no dynamic client registration and no Client ID Metadata Documents. It issues no refresh tokens. It takes two grants: the RFC 8693 token exchange (hop 0 from an OIDC ID token or an ID-JAG, and hop n to n+1 from an attenuo token) and the RFC 7523 JWT bearer grant with an ID-JAG. Every client is an `[[agents]]` entry the operator configured.

What should the server publish, where should the URLs in it come from, and what should it say about an authorization server that is not a full one?

## Decision Drivers

- Say only what is true. Do not list an endpoint, a grant type or a binding the server does not serve.
- Every URL comes from configuration, never from a request: no `Host`, no `X-Forwarded-*`. A cached document must be the same for every caller.
- The token a client gets must be one the proxy accepts. The MCP specification says a client MUST NOT send the MCP server tokens other than ones issued by its authorization server, and the proxy accepts only tokens whose `iss` is `[issuer] issuer`.
- No new error code, and no change to the codes and bodies clients already see.
- The answers are public and cheap: no credential, no storage read, no work that grows with the request.
- An operator who does not want it can turn it off. A deployment that cannot serve it truthfully gets it off, with a log line that says why.

## Considered Options

For what the documents name as the authorization server (the hard part):

- A. Serve RFC 8414 metadata for attenuo's own token endpoint, list attenuo's issuer in `authorization_servers`, and list only the grants and methods it has.
- B. A config key that puts the operator's identity provider in `authorization_servers`.
- C. Both A and B.
- D. Serve only the Protected Resource Metadata, with no `authorization_servers`.

For when it is on:

- E. Opt in.
- F. On by default when the config allows it, with `"on"` and `"off"` to force either way.

## Decision Outcome

Chosen options: A and F.

### What is served

With `[oauth_discovery]` on, the main listener (and the forwarding listener, ADR-0021) serves three public `GET` routes:

| Route | Document |
| --- | --- |
| `/.well-known/oauth-protected-resource/mcp/{server}` | RFC 9728 metadata of `/mcp/{server}`, for each `[[upstreams]]` entry |
| `/.well-known/oauth-protected-resource` | RFC 9728 metadata of the base URL |
| `/.well-known/oauth-authorization-server` | RFC 8414 metadata of the issuer and its token endpoint |

The Protected Resource Metadata of `/mcp/github` at `https://attenuo.example.com` with the defaults:

```json
{
  "resource": "https://attenuo.example.com/mcp/github",
  "authorization_servers": ["https://attenuo.example.com"],
  "bearer_methods_supported": ["header"],
  "dpop_signing_alg_values_supported": ["EdDSA", "ES256"]
}
```

- `resource` is exactly the URL of the MCP endpoint: `[server] public_url` plus `/mcp/{server}`, with no trailing `/`. This is the value RFC 9728 §3.3 tells the client to compare with the URL it called, and the canonical URI the MCP specification asks a client to send as `resource` (RFC 8707).
- `authorization_servers` is `[issuer] issuer`, the `iss` of every token the proxy accepts.
- `bearer_methods_supported` is `["header"]`: the proxy reads the token from `Authorization` only.
- `dpop_signing_alg_values_supported` is the algorithms the proxy accepts in a DPoP proof, unless `[token] dpop = "off"`. `dpop_bound_access_tokens_required: true` is added with `[token] dpop = "required"`, the one mode where the proxy refuses unbound tokens.
- `tls_client_certificate_bound_access_tokens: true` is added with `[token] tls_client_certificate_bound_access_tokens = true`, the mode where new tokens get bound to a certificate.
- `resource_name` and `resource_documentation` are added when `[oauth_discovery]` sets them. They are the same in every document. `resource_name` is 1 to 200 characters with no control character; `resource_documentation` is an `https://` or `http://` URL of at most 2000 bytes.
- Left out: `jwks_uri` (the proxy signs no response), `scopes_supported` (see below), `resource_signing_alg_values_supported`, `authorization_details_types_supported` (the proxy takes no `authorization_details`), `signed_metadata`, `resource_policy_uri` and `resource_tos_uri`.

The root document has the same members with `resource` set to the base URL. A client that probes the root for `/mcp/github` gets a `resource` that does not match the URL it called, and RFC 9728 §3.3 tells it to discard the document. That is correct: the root document describes the base URL (where `POST /token/renew` and AuthZEN take tokens too), not an MCP endpoint. The client finds the right document through the challenge or the path-suffixed URL, which it tries first.

The Authorization Server Metadata with the defaults:

```json
{
  "issuer": "https://attenuo.example.com",
  "token_endpoint": "https://attenuo.example.com/token",
  "jwks_uri": "https://attenuo.example.com/.well-known/jwks.json",
  "grant_types_supported": ["urn:ietf:params:oauth:grant-type:token-exchange"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "private_key_jwt"],
  "token_endpoint_auth_signing_alg_values_supported": ["RS256", "ES256", "EdDSA"],
  "authorization_details_types_supported": ["attenuo_capabilities"],
  "dpop_signing_alg_values_supported": ["EdDSA", "ES256"]
}
```

- `grant_types_supported` always has the token exchange. When an `[[idps]]` entry accepts ID-JAGs (`credentials` holds `"id-jag"`, the default), it also has `urn:ietf:params:oauth:grant-type:jwt-bearer`, and `authorization_grant_profiles_supported` is `["urn:ietf:params:oauth:grant-profile:id-jag"]`, the value draft-ietf-oauth-identity-assertion-authz-grant-06 §7.2 asks a resource authorization server to advertise.
- `token_endpoint_auth_methods_supported` is what `POST /token` takes. It is always there, because leaving it out would mean `client_secret_basic` (RFC 8414 §2). Which method one client uses is its `[[agents]]` entry; the list says what the server can check.
  - `client_secret_basic`, `client_secret_post` and `private_key_jwt`, unless `[token] actor_auth = "actor_token"`, which refuses every client credential. `tls_client_auth` and `self_signed_tls_client_auth` are added only when a listener takes client certificates (`[server.tls] client_certificates = "optional"` or `[server.forwarded_client_cert]`).
  - `none` whenever some token request can succeed with no client credential under the running config. An RFC 8693 `actor_token` is not a client authentication method, so a request that authenticates with one alone is a `none` request. That is the case in three configs, each checked against the token route: `actor_auth = "actor_token"` (the only way to authenticate, so the list is `["none"]`); the default `actor_auth = "either"` with at least one `[[actor_trust]]` entry, where an `actor_token` alone is accepted at hop 0 and in an exchange; and `[token] require_actor_auth = false`, where an exchange of an attenuo token needs no authentication at all. With `"either"` and no `[[actor_trust]]`, or with `"secret"`, every request needs a client credential, and `none` is not listed.
- `token_endpoint_auth_signing_alg_values_supported` is there because `private_key_jwt` is listed, as RFC 8414 §2 requires.
- `authorization_details_types_supported` is `["attenuo_capabilities"]`, the RFC 9396 type `POST /token` takes.
- `dpop_signing_alg_values_supported` and `tls_client_certificate_bound_access_tokens` follow the same settings as in the Protected Resource Metadata.
- Left out because they do not exist: `authorization_endpoint`, `registration_endpoint`, `response_types_supported`, `code_challenge_methods_supported`, `revocation_endpoint`, `introspection_endpoint`, `scopes_supported`. RFC 8414 §2 marks `response_types_supported` REQUIRED. attenuo has no authorization endpoint, so no response type is true, and §3.2 forbids an empty array. We leave it out and say so here. A client that insists on it rejects the document. Such a client wants an authorization endpoint, which attenuo does not have, so it could not have completed anyway.
- No OpenID Connect Discovery document (`/.well-known/openid-configuration`): attenuo is not an OpenID provider.

`scopes_supported` is left out of both documents. attenuo's scope tokens are `server:tool` capability names, and which ones a user may get is `[[root_grants]]`, per user and agent. A list in a public document would either leak the grant table or name scopes most callers cannot get.

### The challenge

On `/mcp/{server}`, every `401` that attenuo itself answers adds `resource_metadata="<url>"` to its challenge, where the URL is that server's document:

```text
WWW-Authenticate: Bearer realm="attenuo", resource_metadata="https://attenuo.example.com/.well-known/oauth-protected-resource/mcp/github"
WWW-Authenticate: DPoP algs="EdDSA ES256", resource_metadata="https://attenuo.example.com/.well-known/oauth-protected-resource/mcp/github"
```

- A request with no token gets two challenges when DPoP is not off: `Bearer` first, then `DPoP algs="..."`. RFC 9449 §7.2 says a resource that takes both schemes may send both, and that a request with no credentials gets no `error`. They go in two header fields, which HTTP allows (RFC 9110 §11.6.1) and which keeps each one simple to read. `Bearer` comes first, so a client that reads only the first field, or only a `Bearer` challenge, still finds `resource_metadata`. Before this change that request got the `Bearer` challenge only. This part does not depend on `[oauth_discovery]`: it is RFC 9449 behaviour, and it is the one change a deployment with discovery off sees.
- A token that does not verify, has expired or has a lease that is no longer live gets `Bearer realm="attenuo", resource_metadata="..."`, as before plus the parameter.
- The DPoP refusals keep their single `DPoP` challenge (`dpop_required`, `invalid_dpop_proof`, `use_dpop_nonce`) with `resource_metadata` added. RFC 9728 §5.1 allows the parameter in any scheme's challenge.
- With `[token] dpop_nonce = "required"`, a `DPoP-Nonce` header goes on every answer with a `DPoP` challenge. The check now looks at every `WWW-Authenticate` field, not only the first, so the two-challenge answer carries a nonce too.
- Status codes, JSON-RPC bodies, `data.reason` and `data.code` are unchanged.
- A `401` from the upstream is not one of attenuo's. The proxy relays the upstream's status and body as they are, and it forwards only a fixed list of response headers (`Content-Type`, `Mcp-Session-Id`, `MCP-Protocol-Version`, `Cache-Control`). `WWW-Authenticate` is not on the list and never will be: the agent authenticates to attenuo, not to the upstream, and an upstream's challenge could name a `resource_metadata` document, and so an authorization server, of the upstream's choosing. So an upstream's `401` reaches the agent with no challenge at all. This change does not alter the relayed status. (Amended 2026-11-29: an upstream's `401` is no longer relayed. The agent gets `502` `upstream_auth_refused` without the upstream's body or challenge, so every `401` on `/mcp/{server}` is attenuo's own; see the follow-ups. `WWW-Authenticate` is still never forwarded.)
- `resource_metadata` is put in a challenge only when every byte of the URL is visible ASCII other than `"` and `\`, so it never needs escaping and a challenge is never malformed. `ProxyConfig::with_challenges` refuses any other URL, and `AuthError::challenges` leaves such a URL out and logs an error rather than build a bad header. The URLs attenuo builds always pass, because of the `public_url` checks below and the server name rules.
- The gateway route `/ext-authz/v1/mcp/{server}` ([design](../design/agentgateway-ext-authz.md)) adds nothing. Its `401` goes to a gateway, and the agent's MCP endpoint is the gateway's URL, not attenuo's, so attenuo's metadata would name the wrong resource.

### Where the URLs come from

Every document is built once, at startup, from `[server] public_url`, `[issuer] issuer`, `[[upstreams]]`, `[[idps]]`, `[token]`, the listener settings and `[oauth_discovery]`. Each answer sends those same bytes. Nothing in a request goes into a document or a challenge: not `Host`, not `X-Forwarded-*`, not `Forwarded`. The only part of the path that is read is the server name, which is looked up and never echoed.

`[server] public_url` must be set. The AuthZEN discovery document falls back to a loopback `Host` when it is unset (SR-19), but these documents do not: when it is unset, discovery is off.

### When it is on

`[oauth_discovery] mode`:

- `"auto"` (the default): on when the documents can be built truthfully, off otherwise, with one log line at startup that names the reason (info level when `public_url` is unset, which is the normal local setup; warn level otherwise).
- `"on"`: the same, but the server refuses to start when they cannot be built.
- `"off"`: nothing is served, the challenges carry no `resource_metadata`.

The documents can be built when:

1. `[server] public_url` is set;
2. it holds only characters a URL holds unescaped (RFC 3986: no space, `"`, `\`, control or non-ASCII character), so it can be quoted in a challenge;
3. it has no userinfo (`user@` or `user:password@` before the host). Userinfo would be copied into every `resource` and every challenge, and RFC 9728 §3.3 has the client compare `resource` with the URL it called. This is checked for discovery only. `[server] public_url` validation may be the better place to refuse userinfo for every use of the URL; that is left for a separate change;
4. it has no path. RFC 9728 §3.1 and RFC 8414 §3.1 put the metadata at the root of the host (`https://host/.well-known/...`). Behind a reverse proxy that serves attenuo under a path, that root is not attenuo's, and attenuo cannot tell what path such a proxy would forward. So that setup is not supported, and says so at startup;
5. `[issuer] issuer` is `public_url`, with or without one trailing `/`. The client is sent to the issuer, and RFC 8414 §3.3 makes it check that the document's `issuer` is the identifier it built the URL from. Only an issuer at this host's root has its metadata here. The examples in this repository already set the issuer to the server's own URL.

Two more forms are allowed but warned about at startup, because a client that normalizes URLs (RFC 3986 §6.2.3) may then not match `resource` with the URL it called: uppercase letters in the host, and the default port written out (`:443` for `https`, `:80` for `http`).

Opt-out rather than opt-in, because the MCP specification makes these documents a MUST for an MCP server, because they hold nothing that is not public already (the token endpoint, the JWKS URL, the upstream names, see below), and because "auto" turns them off where they would not be true. `"off"` is there for an operator who wants no change at all, or who fronts attenuo with a gateway that serves its own metadata.

### Names of upstreams

The path-suffixed route answers `404` with an empty body for a name that is not an `[[upstreams]]` entry, the same answer as any unknown path. It does not list the names. That is no new disclosure: `POST /mcp/{name}` already answers an unknown name with `404` `unknown_server` before it looks at the token, and a known one with `401`. Anyone can tell which names exist from that. An upstream name is not a secret in attenuo's model; the capabilities and policies are.

### Caching, cost and CORS

- `Cache-Control: public, max-age=300`. RFC 9728 §7 asks for `Cache-Control` with `max-age`. The documents change only with the config, which changes only at a restart. Five minutes keeps a changed DPoP or binding setting from being cached for long. `public` is safe because the bytes are the same for everyone.
- An answer is a hash-map lookup and a copy of a few hundred bytes, behind the same in-flight cap and deadlines as every route of the main listener (`[limits]`). Nothing is read from storage and nothing is logged per request beyond the request span.
- No CORS headers. Neither RFC 9728, RFC 8414 nor the MCP specification asks for them, attenuo sends CORS headers nowhere, and attenuo's clients are agents and SDKs, not browser pages. A browser-based MCP client would also need CORS on `/mcp/{server}` and on `/token` to read the `WWW-Authenticate` header and get a token, which is a separate decision.

### What works and what does not

This makes attenuo discoverable. It does not make attenuo a full OAuth authorization server, and a client that only knows the authorization code flow cannot get a token from attenuo alone. Plainly:

- **Works:** an agent that already holds an identity provider credential (an OIDC ID token or an ID-JAG) and is an `[[agents]]` entry. It can start from the MCP URL, follow the `401` to the metadata, find `token_endpoint`, and exchange its credential there, with the token exchange or the JWT bearer grant. This is the flow of the MCP "Enterprise-Managed Authorization" extension (ID-JAG): the client gets an ID-JAG for attenuo from its identity provider (whose `aud` is attenuo's issuer, as both that extension and attenuo require) and presents it as a JWT bearer grant at attenuo's token endpoint. The ID-JAG's `resource` claim can be the `resource` value of the metadata, which `[idps.id_jag_ceiling] resources` can map to upstream names.
- **Works:** the SDKs and `attenuo connect` as before. They do not use discovery yet.
- **Does not work:** a generic MCP client (a desktop app, an IDE) that runs the authorization code flow with PKCE in a browser. It finds no `authorization_endpoint` and stops. That is the true answer: attenuo has none. Those clients keep using `attenuo connect` or a static header, as the integration guide says.
- **Does not work:** a client that expects dynamic client registration or a Client ID Metadata Document. Every client must be an `[[agents]]` entry.
- **Different from the MCP specification, closed by [ADR-0032](0032-resource-indicators.md):** when this was decided, the token's `aud` was `[issuer] audience`, one value for every upstream, not the URL of one MCP endpoint (RFC 8707), and a `resource` parameter at `/token` was ignored. What limited a token to one upstream was its capabilities (`server:tool`), checked on every call. A token for `github` reached `/mcp/files` and was accepted there: no `401`, a `tools/list` filtered to nothing, and each `tools/call` refused with `-32003` `capability_denied`. ADR-0032 binds a token to the endpoints named in `resource`; a token minted without it still behaves as described here.
- **Changes on upgrade:** under the default `mode = "auto"`, a deployment whose `public_url` and `issuer` are equal starts sending `resource_metadata` without a config change. A client configured with a static bearer header whose token then expires gets a `401` that invites it to OAuth discovery. A generic MCP client will likely follow it, find no `authorization_endpoint`, and report a metadata validation error instead of a plain `401`. `mode = "off"` restores the old `401`.

### Why not B or C

Putting the operator's identity provider in `authorization_servers` would send the client to an authorization server whose access tokens the proxy refuses. The proxy accepts only tokens with attenuo's `iss`. The MCP specification says the client MUST NOT send the MCP server tokens from any other authorization server, so a document naming the identity provider tells the client something false. The identity provider is where the agent gets its *credential*, which it then exchanges at attenuo; the ID-JAG flow above covers that with attenuo as the authorization server. A key for B can be added later if a real setup needs it, for example a gateway that runs the authorization code flow and exchanges for attenuo tokens itself. Then its issuer would be the one to name.

### Why not D

A document with no `authorization_servers` is allowed by RFC 9728 but not by the MCP specification, and a client can do nothing with it.

### Consequences

- Good, because a client that follows the MCP specification finds the token endpoint from the MCP URL alone, and the DPoP and certificate binding rules from the metadata.
- Good, because the documents and challenges are built from configuration only, and are the same for every caller.
- Good, because nothing is advertised that the server does not do, and "auto" keeps the documents off where they would not be true.
- Bad, because a generic MCP client that needs the authorization code flow still cannot get a token from attenuo alone, and now finds that out from the metadata instead of failing earlier.
- Bad, because the Authorization Server Metadata leaves out `response_types_supported`, which RFC 8414 marks REQUIRED. A strict client rejects it.
- Bad, because a client with a static bearer header whose token expires is now invited to OAuth discovery, and a generic MCP client will likely report a metadata validation error. `mode = "off"` restores the old `401`.
- Bad, because a `401` on `/mcp/{server}` with no token now has a second `WWW-Authenticate` field when DPoP is not off, whatever `[oauth_discovery]` says. A client that reads only the first field sees the same challenge as before.
- Neutral, because the Rust API gains `ProxyConfig::resource_metadata`, `ProxyConfig::offer_dpop`, `ProxyConfig::with_challenges` (which returns `Result<ProxyConfig, InvalidChallengeUrl>`), `AuthError::challenges` and `is_challenge_url` in `attenuo-proxy`, and `Config::oauth_discovery` in `attenuo-server`. Code that builds `ProxyConfig` with a struct literal must add the fields.
- Neutral, because a deployment whose `public_url` and `issuer` are equal gets the documents after an upgrade without changing its config. Set `mode = "off"` to keep the old answers.

### Confirmation

`crates/attenuo-server/tests/oauth_discovery.rs`, over real sockets:

- `the_documents_of_a_plain_config_adr0031`, `dpop_required_id_jag_and_names_in_the_documents_adr0031`, `certificate_bound_tokens_in_the_documents_adr0031`: the exact JSON of each document for three configurations, checked as a client checks them (the challenge's URL is the RFC 9728 §3.1 URL of the endpoint, `resource` is the endpoint, the authorization server metadata is at the RFC 8414 §3.1 URL of the issuer and names it as `issuer`, no member is an empty array), and the forwarding listener serving the same bytes.
- `every_401_of_the_proxy_names_the_metadata_adr0031`: every `401` path of the proxy on `/mcp/{server}`, with unchanged bodies. No token and a token that does not verify, for `POST`, `GET` and `DELETE`. A DPoP-bound token without a proof and with a bad one. A revoked lease, for `POST` (the lease check of the JSON-RPC path) and for `GET` and `DELETE` (the lease check of the passthrough). An expired token, for `POST` and `GET`. Each upstream names its own document; an unknown upstream is still `unknown_server` with no challenge. Removing `resource_metadata` from either lease check makes this test fail: on `GET` for the passthrough, on `POST` for the JSON-RPC path.
- `an_upstream_401_carries_no_challenge_adr0031`: an upstream that answers `401` with its own `WWW-Authenticate: Bearer resource_metadata="https://evil.example/..."`. The agent gets the `401` and the upstream's body, and no `WWW-Authenticate` at all, on `GET` and `POST`. Adding `www-authenticate` to the forwarded headers makes it fail. (Amended 2026-11-29: the test now checks the `502` `upstream_auth_refused` on `GET`, `POST` and `DELETE`, with no challenge and none of the upstream's body, and that attenuo's own `401` still names attenuo's metadata. Since the upstream's `401` is no longer relayed, adding `www-authenticate` to the forwarded headers would not show there; `WWW-Authenticate` on a relayed answer is caught by `an_upstream_403_is_still_relayed_without_its_challenge` in `crates/attenuo-proxy/tests/upstream_auth_refused.rs`, whose `403` carries a challenge of the upstream.)
- `a_token_for_one_server_does_nothing_at_another_adr0031`: the audience gap above, as it behaves for a token bound to no resource (ADR-0032).
- `dpop_nonces_with_the_metadata_adr0031`: the two-challenge answer carries `DPoP-Nonce`, and `use_dpop_nonce` keeps its challenge with the parameter.
- `a_lying_host_changes_no_url_adr0031`: `Host`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-Prefix` and `Forwarded` that lie change no byte of any document or challenge.
- `an_unknown_upstream_is_an_unknown_path_adr0031`, `off_serves_nothing_and_changes_no_challenge_adr0031`, `mode_on_refuses_to_start_without_what_it_needs_adr0031`, `the_gateway_route_names_no_metadata_adr0031`.
- Unit tests in `crates/attenuo-server/src/discovery.rs` for the conditions (userinfo included), the warnings about an uppercase host and a default port, the checks of `resource_name` and `resource_documentation`, and the client authentication methods for each `actor_auth`, with and without `[[actor_trust]]`, and with `require_actor_auth = false`. Unit tests in `crates/attenuo-proxy/src/auth.rs` for `is_challenge_url`, `AuthError::challenges` with a URL it must leave out, and `ProxyConfig::with_challenges` refusing one.

### What could not be checked against the texts

The MCP specification (revision 2026-07-28: "Authorization" and "Authorization Server Discovery"), RFC 9728, RFC 8414, RFC 9449 and the Enterprise-Managed Authorization extension were read for this decision. Section 7.2 of draft-ietf-oauth-identity-assertion-authz-grant-06 was read in part (the parameter name and the profile value). Not read again for this change, and used from memory: RFC 6750 §3 (the `Bearer` challenge), RFC 9110 §11.6.1 (several challenges in one answer), RFC 8705 §3.3 (`tls_client_certificate_bound_access_tokens` in server metadata), RFC 9396 §10 (`authorization_details_types_supported`), RFC 7591's meaning of `none` as an authentication method, and the IANA registration of `authorization_grant_profiles_supported`. Whether MCP client libraries read a second `WWW-Authenticate` field, and how strictly they check RFC 8414 documents, was not tested against any library.

## Pros and Cons of the Options

### A. attenuo's own token endpoint as the authorization server

- Good, because the issuer named is the issuer of the tokens the proxy accepts.
- Good, because the ID-JAG flow of the MCP enterprise extension maps onto it directly.
- Bad, because the token endpoint is not a full authorization server, and a strict RFC 8414 client may reject the document.

### B. The operator's identity provider

- Good, because a generic client could run its usual authorization code flow there.
- Bad, because the access token it gets is refused by the proxy, so the document would be false.

### C. Both

- Bad, because it adds B's false entry to A.

### D. No authorization server

- Bad, because MCP clients can do nothing with it.

### E. Opt in

- Good, because nothing changes for anyone who does not ask.
- Bad, because the MCP specification makes it a MUST, and most operators would not know to turn it on.

### F. On when the config allows it

- Good, because a deployment that can serve it truthfully does, without a change.
- Bad, because an upgrade changes the `401` header of a deployment whose `public_url` and `issuer` are equal, until it sets `mode = "off"`.

## More Information

Related: [ADR-0007](0007-actor-authentication.md) (actor authentication), [ADR-0017](0017-private-key-jwt.md) (`private_key_jwt`), [ADR-0019](0019-self-signed-tls-client-auth.md) and [ADR-0020](0020-pki-tls-client-auth.md) (TLS client authentication), [ADR-0021](0021-forwarded-client-certificates.md) (the forwarding listener), [ADR-0022](0022-certificate-bound-tokens.md) (certificate-bound tokens). The settings are in the [configuration reference](../reference/config.md#oauthdiscovery), the routes and the header in the [HTTP API reference](../reference/http-api.md#oauth-discovery), and what a client can do with them in [Integrating MCP clients](../guides/integrating-mcp-clients.md#oauth-discovery).

Follow-ups, not in this change:

- Teach the Python and TypeScript SDKs to read the challenge and the metadata to find the token endpoint. (Amended 2026-11-29: partly done. The SDKs now read the challenge and the protected resource metadata to find the `resource` of an endpoint ([ADR-0032](0032-resource-indicators.md)). They still do not read the authorization server metadata or find the token endpoint from it.)
- Done (after this ADR): a `401` from the upstream (and a `407` that reaches attenuo as an answer, not to a `CONNECT`) is answered `502`, `-32005`, `data.reason` `upstream_auth_refused`, on `POST`, `GET` and `DELETE`, without the upstream's body or challenge. Every `401` on `/mcp/{server}` is now attenuo's own. The test `an_upstream_401_carries_no_challenge_adr0031` checks the new answer. See the [HTTP API reference](../reference/http-api.md#mcp-proxy).
- MCP revision 2026-07-28. The proxy implements the Streamable HTTP transport of MCP revisions 2025-03-26 to 2025-11-25: sessions (`Mcp-Session-Id`), the `GET` listen stream and the session `DELETE`. It does not support revision 2026-07-28 yet: it does not forward the `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` headers that revision requires, and that revision has no sessions, `GET` stream or `DELETE`. The Python and TypeScript SDKs do not send `Mcp-Protocol-Version`.
- Add `error="invalid_token"` to the `Bearer` challenge of a token that does not verify, has expired or has a revoked lease, as RFC 6750 §3 describes. The challenge today names no `error`, as before this change. (Done 2026-11-29, after this ADR: such a challenge now has `error="invalid_token"` and the reason code as `error_description`; a request with no token and a `lease_error` still name no `error`. The statuses and bodies are unchanged. See the [HTTP API reference](../reference/http-api.md#oauth-discovery).)
- Refuse userinfo in `[server] public_url` for every use of the URL, not only for discovery.
- Per-upstream `resource_name`.
- An audience per MCP endpoint (RFC 8707): done in [ADR-0032](0032-resource-indicators.md).
- Support for a `public_url` with a path.

### Note 2026-12-22: text out of date at acceptance

With a `[[wag_issuers]]` entry the metadata also lists the grant of ADR-0042.
