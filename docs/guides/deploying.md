# Deploying

This guide covers what to change between "it runs on my laptop" and "other people and other machines depend on it". Read the limits first. They decide whether v0 fits your situation.

## What v0 is and is not

attenuo is pre-alpha. Do not treat this guide as a statement that it is ready for production. It is a list of what you would have to do if you ran it anyway, for example in a staging environment or a closed pilot.

- **One node on SQLite.** With the default store there is no clustering, no replication and no leader election. One server process owns one SQLite file, and the server enforces it: a second server on the same file refuses to start (see [One process per file](#one-process-per-file)).
- **SQLite by default.** The audit log and the lease registry live in the same SQLite file, in WAL mode. Store calls run on the blocking pool, and audit appends go through one writer thread that commits whatever is queued in one transaction (group commit). On a shared 4-core development container a file-backed server handled about 3,000 to 4,500 calls per second at one hop (memory: about 5,000 to 6,600); see [design/performance.md](../design/performance.md) for the method and the caveats.
- **No high availability.** If the process is down, every call through the proxy fails. That is by design: attenuo fails closed. Do not start a second replica against the same file, or against a copy. Against a copy, each process keeps its own idea of which leases are revoked and how much of a run limit is spent. Against the same file, the lease registry and the counters are shared, but the state that makes a credential single use, the locks that serialise a run's budgeted decisions and a user's decisions under a per-user window, and the loaded policy set live in each process, so a credential can be redeemed once per replica and a reload reaches one replica only. Per-user windows (`context.usage.user_window`) are therefore a single-replica guarantee: against a copy each replica keeps its own windows, so a user gets the cap once per replica, and against the same file two replicas can each pass a call the window should have stopped. A window that guards money should also run at `[audit] durability = "full"`: at `"normal"` a power failure can drop the newest commits, and a lost window charge can be spent again in the same window (a call that also charges a `sum` limit already commits with a full sync). The inventory is in [multi-replica readiness](../design/multi-replica.md) (proposed).
- **Postgres for more than one node (experimental).** With `[store] backend = "postgres"` several nodes share one Postgres database: one leader serves, the others wait as standbys and take over when it stops. The store is experimental for this release. Read the [high-availability guide](high-availability.md) before you use it: it lists what it needs from Postgres, the checks that refuse a start, the measured failover times and the limits. Everything else in this guide about one node applies to SQLite only.
- **TLS on the main listener only, and off by default.** The server speaks plain HTTP unless you set `[server.tls]`. Most setups still end TLS in a reverse proxy in front of it. The admin and metrics listeners always speak plain HTTP; the console listener can serve TLS with its own certificate ([`[admin_ui.tls]`](../reference/config.md#adminuitls)). See [TLS in attenuo itself](#tls-in-attenuo-itself).
- **Static admin tokens.** Each operator can have a token of its own with a role (`[[admin.operators]]`, [ADR-0016](../decisions/0016-admin-operators.md)): `viewer`, `operator` (also revokes and decides approvals) or `admin`. There is no login, no expiry and no rotation short of editing the config and restarting. Admin actions (lease revocations, policy reloads, refunds, development root mints, operator approvals) are recorded in the audit log under the operator, `urn:attenuo:admin:<name>`, or `urn:attenuo:admin` for the single `[admin] token`; the `urn:attenuo:` prefix is reserved, so no identity provider can issue such a subject.
- **Metrics on a side listener only.** `GET /metrics` (Prometheus text) is served on its own loopback listener when you enable it, with no authentication. See [What to monitor](#what-to-monitor).
- **Manual key rotation with no overlap.** See [Key rotation](#key-rotation).

The full list of known gaps is at the end of [design/server.md](../design/server.md#known-limits-v0). The open security findings are in the threat model's [residual risks](../spec/threat-model.md#residual-risks-to-track); the twenty review passes, from [pass 1](../research/security-review-2026-10-22.md) to [pass 20](../research/security-review-2026-11-16-pass20.md), are listed in the [status page](../status.md).

## Production checklist

Go through this before pointing anything real at the server.

- [ ] `[dev] allow_root_mint` is `false` or absent. With it on, anyone holding the admin token can mint a root token for any user. When another host reaches the admin API's listener (`[admin] listen`, else `[server] listen` or the host of `[server] public_url`, is not loopback) the server refuses to start with it; `[dev] allow_root_mint_off_loopback` exists only for the docker-compose demo and must not appear in your config.
- [ ] Root tokens come from a real identity provider: `[[idps]]`, `[[agents]]`, `[[root_grants]]`. See [Identity providers](identity-providers.md). An entry with `[idps.id_jag_ceiling]` also has `credentials = ["id-jag"]`, or an agent that can present the issuer's ID tokens gets past the ceiling (the server warns at start).
- [ ] Each person who operates the server has an `[[admin.operators]]` entry of their own with the least role they need (`attenuo admin operator new --name <name> --role viewer|operator|admin`), so the audit log names who acted; see [admin operators](#admin-operators). If you keep `[admin] token` (or `ATTENUO_ADMIN_TOKEN`, which overrides it), it is a long random value that is not in any example, not in version control and not shared with agents. Generate it with `openssl rand -hex 32`. When the server is [reachable from another host](../reference/config.md#what-counts-as-reachable-from-another-host), also through a proxy, it refuses to start with no admin credential at all, or with an `[admin] token` shorter than 32 bytes or a known placeholder. The server cannot tell whether a token was leaked.
- [ ] Every agent that receives a token is an `[[agents]]` entry with its own secret or, to keep no shared secret on the server, its own public key (`jwks`, or `jwks_url` for keys the agent publishes itself, [`private_key_jwt`](identity-providers.md#a-key-instead-of-a-secret)): token exchanges authenticate as their `actor` (`[token] require_actor_auth`, on by default). Each secret is a new random value (`openssl rand -hex 32`), not one from `config/example.toml` or a demo: a server that is [reachable from another host](../reference/config.md#what-counts-as-reachable-from-another-host) refuses the published ones, at start and on an agents reload.
- [ ] `[policy] unknown_tools` is `deny` (the default) or `sensitive`, not `allow`.
- [ ] `/admin/*` is not reachable from the networks agents live on: `[admin] listen` gives it a port of its own. See [Network exposure](#network-exposure).
- [ ] Agents reach attenuo over HTTPS only. TLS ends in a reverse proxy in front of it, or in attenuo itself with `[server.tls]` ([TLS in attenuo itself](#tls-in-attenuo-itself)). `[server] public_url` is the `https://` URL agents use, and agents, the CLI and the SDKs are given that URL itself: they follow no redirect, so a URL that redirects is an error ([TLS and a reverse proxy](#tls-and-a-reverse-proxy)). A plain `http://` `public_url` on a host that is not loopback refuses to start unless `[server] allow_insecure_http = true`, which you should not need.
- [ ] Every `[[idps]]`, `[[actor_trust]]`, `[[agents]]` and `[[peps]]` key URL (`jwks_url`, `spiffe_bundle_url`, or the IdP `issuer` used for discovery) is the final `https://` URL, with no `user:password@` in it. Plain `http://` is accepted only on loopback, and redirects are not followed, so a key URL that redirects fails every ID or actor token it should verify. Its certificate chains to a root built into attenuo (the web PKI) or, for a private CA, to a CA in that entry's `ca_pem_path` ([private CAs for key URLs](identity-providers.md#private-cas-for-key-urls)).
- [ ] `[issuer] private_key_pem_path` is set, the file is mode 0600, owned by the service user, and backed up somewhere safe. Without the setting the server makes a new key at every start and every token dies on restart.
- [ ] `[audit] sqlite_path` is a real path on durable storage. The default is `:memory:`, which loses the audit log and every lease on exit. The server logs a warning when it is in memory.
- [ ] `[issuer] issuer` is the URL clients will use, for example `https://attenuo.example.com`. It becomes the `iss` of every token, and changing it later invalidates tokens. `[server] public_url` is set to the same base URL so the AuthZEN discovery document points at the right host, and so the OAuth discovery documents for MCP clients are served ([`[oauth_discovery]`](../reference/config.md#oauthdiscovery): on by default when the two are equal and `public_url` has no path). Off a loopback `listen` address the server refuses to start without it.
- [ ] `[policy] policies_path` points at your policy, and the catalog lists every tool a policy names.
- [ ] Every tool on the upstream that agents should call is in the catalog. With the default `[policy] unknown_tools = "deny"`, a tool missing from the catalog is denied with `tool_not_in_catalog`; with `"allow"` it is neither `readonly` nor `sensitive`, so rules that depend on those attributes do not see it.
- [ ] The config file is mode 0600, and only the people allowed to be admins can edit it: whoever can edit it can add an `[[admin.operators]]` entry with role `admin`. It holds secret hashes and possibly the admin token. The admin token can come from `ATTENUO_ADMIN_TOKEN` instead, `[telemetry]` reads the standard `OTEL_*` variables ([observability](observability.md)), and any scalar key can be set with an `ATTENUO__<SECTION>__<KEY>` variable ([environment overrides](../reference/config.md#environment-overrides)). The file is still read, and lists and arrays of tables (`[[agents]]`, `[[upstreams]]`, ...) come only from it. Nothing is substituted inside the file.
- [ ] You have read the [threat model](../spec/threat-model.md) section "What attenuo does not prevent" and have decided how the agents' other routes (direct API keys, local STDIO servers) are closed.
- [ ] `[limits]` fits your load: `max_in_flight` above your peak of concurrent requests, the per-run and per-agent rate limits (off by default) set for your busiest legitimate run and agent if you want one caller kept from crowding out the rest, and the limits on failed sign-ins (on by default) fit the number of agents that share one address behind your proxy or NAT. Set `authzen_search_requests_per_minute` if agents can reach AuthZEN action search, where the caller chooses the arguments to try. See [Load limits](#load-limits).
- [ ] Behind a reverse proxy, load balancer or NAT, every caller shares one peer address, and both failed sign-in limits are on by default per peer address: `token_unauthenticated_requests_per_minute` (1200) and `admin_failed_auth_per_minute` (60). One failing caller there can hold the others off for the rest of the minute, on the admin bearer API (revocation included) and on token requests. Give the admin API its own listener (`[admin] listen`), or set the key to `0` and limit per client address at the proxy. Console access through SSO is not affected ([load limits](#load-limits)).
- [ ] Something checks `attenuo audit verify` on a schedule, and `[audit.sink]` ships checkpoints off the host ([audit log](../concepts/audit-log.md#shipping-checkpoints-off-the-host)). The server signs checkpoints itself (`[audit] checkpoint_every`, `checkpoint_interval_seconds`); `audit verify` reports the last signed `seq`.

## Network exposure

The default bind is `127.0.0.1:8080`. Keep it that way and put a reverse proxy in front, unless you have a reason not to. Without a proxy, set `[server.tls]` before you bind off loopback ([TLS in attenuo itself](#tls-in-attenuo-itself)).

The routes fall into three groups:

| Routes | Who should reach them |
| --- | --- |
| `POST /mcp/{server}`, `GET`/`DELETE /mcp/{server}` | Agents and MCP clients |
| `POST /token`, `POST /token/renew`, `POST /access/v1/evaluation`, `GET /.well-known/*` | Agents, and PEPs for AuthZEN |
| `/admin/*` | Operators only |
| `GET /healthz` | Your health checker |

Without `[admin] listen`, `/admin` is on the same listener as everything else. On `127.0.0.1` that is fine for local use. When other hosts reach that listener, by its own address or through a proxy or a tunnel that `[server] public_url` names, the admin tokens would be the only thing between the agents' network and "revoke any lease, reload policy, read the audit log", so the server refuses to start that way. Give the admin API a listener of its own:

```toml
[server]
listen = "0.0.0.0:8080"
public_url = "https://attenuo.example.com"

[admin]
# /admin/* only here; the main listener answers it as an unknown path (404).
listen = "127.0.0.1:9102"
```

Operators then reach it on the host or over an SSH tunnel (`ssh -L 9102:127.0.0.1:9102 host`), and point the CLI's admin requests at it with `--admin-server` or `ATTENUO_ADMIN_SERVER` (`export ATTENUO_ADMIN_SERVER=http://127.0.0.1:9102`, then `attenuo lease revoke ...`), or the SDKs' `AdminClient("http://127.0.0.1:9102", token)`. The CLI sends only `/admin/*` there; everything else (`token exchange`, `call`, `tools`, `health`, the JWKS) keeps going to `--server`, the main URL, so there is no URL to switch between commands. On a private operator network, `listen` can be that interface's address; the admin token must then be a strong one, as for any listener off loopback. The admin console (`[admin_ui]`) has its own listener and is not affected.

If something in front of the server already keeps `/admin/` away from agents (the reverse proxy below, or a container whose port is published on the host's loopback only), `[admin] serve_on_main_listener = true` keeps the admin API on the main listener all the same; the server logs a warning at startup. Prefer `[admin] listen`: it holds even when the proxy is bypassed.

Two other exposure points to think about:

- **`POST /access/v1/evaluation` without a bearer** is refused with 401 unless `[authzen] allow_unsigned_chain = true`. With it on, only `[[peps]]` clients that authenticate can send a chain in the body, and the chain must be one this server issued (each lease is bound to its chain). See [Integrating MCP clients](integrating-mcp-clients.md#using-the-authzen-endpoint-from-a-non-mcp-pep).
- **`POST /token` for hop 0** does an outbound fetch to your identity provider's discovery and JWKS URLs, but only after the agent has authenticated. Unknown issuers are rejected without a network call. These fetches, and those for `[[actor_trust]]` keys, use `https://` only (plain `http://` only to a loopback host) and follow no redirects, so neither a network attacker nor a redirect can swap in keys that would forge ID or actor tokens.

## TLS and a reverse proxy

Put anything that terminates TLS in front: Caddy, nginx, Envoy, a cloud load balancer. Two things matter for MCP:

- **Do not buffer responses.** Streamable HTTP can answer with `text/event-stream`. A proxy that buffers will hold events back.
- **Keep read timeouts long** enough for slow tools.
- **Point clients at the final URL.** The CLI and both SDKs follow no redirect (SR-112): a `307` or `308` would send a token request's body, with the agent's client secret or assertion and the subject token, again to wherever `Location` names. A 3xx is an error that names the status and the `Location` (`ApiError` `redirect_not_followed` in the SDKs, exit 1 in the CLI). So a reverse proxy that redirects `http://` to `https://`, or one host name to another, now produces that error instead of a silent second request: give clients the `https://` URL that answers without a redirect, the `[server] public_url`.

A minimal Caddy file. Untested, but small enough to check by eye:

```text
attenuo.example.com {
    @admin path /admin/*
    respond @admin 404
    reverse_proxy 127.0.0.1:8080 {
        flush_interval -1
    }
}
```

Behind such a proxy `[server] public_url` is its `https://` URL, so the server asks for one of the two keys above although it listens on `127.0.0.1`. With `[admin] listen` (the better choice) the `/admin/*` block is not needed, and harmless. With `serve_on_main_listener = true` the block is what hides `/admin` from the public name, and operators reach it on `127.0.0.1:8080` directly. With tenancy on, the same listener serves each tenant's `/t/<tenant>/admin/*` too, so hide that as well, with `@admin path_regexp ^/(t/[^/]+/)?admin/` in place of the `@admin` line above. A `path` with `/t/*/admin/*` is not enough: a `*` there stops at the next `/`.

For nginx, the equivalent pieces are `proxy_pass http://127.0.0.1:8080;`, `proxy_buffering off;`, `proxy_http_version 1.1;` and a `location /admin/ { return 404; }` block (with tenancy on also `location ~ ^/t/[^/]+/admin/ { return 404; }`). Untested.

attenuo builds the AuthZEN discovery document from `[server] public_url`, which is required whenever `listen` is not a loopback address, so a forged `Host` header cannot put another host's URLs into a document a shared cache might keep. Only on a loopback listener without `public_url` does it fall back to `Host`, and then it accepts only `localhost`, `127.0.0.1` or `[::1]` (with an optional port) and answers 400 `invalid_host` to anything else. It does not use `X-Forwarded-*` headers. The OAuth discovery documents and the `resource_metadata` of the proxy's 401 answers have no fallback: they are built from `public_url` only, and are off without it.

### TLS in attenuo itself

A reverse proxy is still the usual setup. If you have none, the main listener (`[server] listen`) can speak TLS itself:

```toml
[server]
listen = "0.0.0.0:8443"
public_url = "https://attenuo.example.com:8443"

[admin]
# Off loopback the admin API needs a listener of its own (see above). It stays plain HTTP.
listen = "127.0.0.1:9102"

[server.tls]
# The server certificate first, then any intermediate certificates.
cert_pem_path = "/etc/attenuo/tls/server.crt"
# One private key: PKCS#8, SEC1 or PKCS#1, not encrypted. ECDSA P-256 is the cheapest to
# serve. Mode 0600 owned by the server's user, or 0640 owned by root with the server's group.
key_pem_path = "/etc/attenuo/tls/server.key"
```

What it does:

- It speaks TLS 1.3 only. A client that only speaks TLS 1.2 cannot connect.
- It offers HTTP/1.1 only (ALPN `http/1.1`). There is no HTTP/2.
- It keeps no sessions. Every connection makes a full handshake.
- It asks for no client certificate, unless you set `client_certificates = "optional"` (below).
- Its key exchange is quantum-safe with every client that supports it ([below](#quantum-safe-key-exchange)).
- The handshake must finish within `[limits] header_read_timeout_seconds`. A peer that connects and sends nothing is dropped then. The request headers get the same timeout again after the handshake.
- A plain-HTTP request to this port fails its handshake, and the server goes on. Each failed handshake is counted in `tls_handshake_failures_total{reason}`. The server logs one at debug at most every 10 seconds, with the number it did not log.
- The startup line `attenuo server listening` says `tls=true`.

What it needs:

- `[server] public_url` must be set and must start with `https://`. `[server] allow_insecure_http` is refused.
- The key must belong to the first certificate in `cert_pem_path`.
- Keep the private key out of `cert_pem_path`, unless both keys name the same file. An encrypted key is refused in either file.
- The key file must be owned by the server's user or by root. It must give others no access, and its group at most read, and that only when root owns it. See [The key file's mode](#the-key-files-mode).

The server reads both files at start. At start it does not check the certificate's dates: an expired certificate is served until clients refuse it. Watch `tls_certificate_not_after_timestamp_seconds` ([what to monitor](#what-to-monitor)).

#### Renewing the certificate

A renewed certificate needs no restart:

1. Write the new certificate chain and key over the files `cert_pem_path` and `key_pem_path` name. Write each one to a temporary file in the same directory, then rename it into place, so a reload never reads half a file. Keep the key file's owner and mode.
2. Run `attenuo admin tls reload` (`POST /admin/tls/reload`, role `admin`). It prints the SHA-256 of the certificate before and after, and the new dates.
3. If it is refused, the old certificate is still in force. The error says what is wrong (`tls_key_mismatch`, `tls_certificate_expired`, ...). Fix the files and run it again.

New connections get the new certificate. Open connections keep the old one until they close. A reload reads the same paths: to use other paths, change the config and restart. A reload makes the startup checks, and also refuses a certificate that has expired, is not valid yet or is a CA, and a chain of more than 10 certificates or 64 KiB. Startup logs a warning for a CA certificate or an over-long chain, and starts. It changes no other TLS setting, and it does not touch client certificates or tokens bound to them. With several replicas, run it against each one. A renewal tool can run step 2 from its hook (certbot `--deploy-hook`, for example). See [TLS certificate reload](../reference/http-api.md#tls-certificate-reload).

#### Quantum-safe key exchange

Someone can record encrypted traffic today and decrypt it years later, once a large enough quantum computer exists. The key exchange of a connection decides whether that works. attenuo offers `X25519MLKEM768` first on every TLS connection, with no setting: it combines X25519 with ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)), and the traffic stays unreadable while either of the two holds. This covers the main listener, the console, the listener for an identity provider (SCIM), and what attenuo connects to: identity providers, Vault, cloud key services, upstreams, webhooks, SIEMs, S3 and Postgres. `attenuo`, the CLI, does the same.

Both sides have to know the group. With a peer that does not, the connection uses P-384, X25519 or P-256 as before, and can be recorded for later. Clients that have it without a setting include Node.js 24 and programs linked with OpenSSL 3.5 or later.

To let only quantum-safe clients in:

1. Watch `tls_handshakes_total{key_exchange}`. Every value but `x25519mlkem768` is a client that needs an upgrade first. Health checks and load balancers that open TLS connections count too. The metric adds up the listeners, so it does not say which of them an older client uses.
2. When only `x25519mlkem768` grows, set `key_exchange = "require_post_quantum"` in `[server.tls]` (and in `[admin_ui.tls]` for the console and `[admin_ui.scim.tls]` for the identity provider) and restart. With several nodes, first bring all of them to a version that has the setting: an older one refuses to start with it in the file. Take it out again before a downgrade. On Postgres a rolling restart is not enough: follow [changing `key_exchange`](high-availability.md#changing-key_exchange).
3. A client that is refused after that gets a failed handshake, and `tls_handshake_failures_total{reason="key_exchange"}` counts it.

To let attenuo connect only to quantum-safe servers:

1. Watch `outgoing_tls_key_exchanges_total{to, key_exchange}`. `to` says what kind of server it was: `upstream`, `key_url` (identity providers, clients' `jwks_uri`, SPIFFE bundles), `token_broker`, `webhook`, `audit_sink`, `key_service`, `kubernetes`, `telemetry` or `database`. Every `key_exchange` but `x25519mlkem768` is a server that needs an upgrade first. The metric does not name the server. `openssl s_client -tls1_3 -connect <host>:<port> -groups X25519MLKEM768` (OpenSSL 3.5 or later) connects only if it knows the group.
2. Wait until attenuo has run for a time in which it used everything it connects to. When every series but those of `x25519mlkem768` is still 0 since that start, set `key_exchange = "require_post_quantum"` in [`[outgoing_tls]`](../reference/config.md#outgoingtls) and restart. It holds for every connection the server makes, those of tenants too. The rules for several nodes in step 2 above are the same here. Do not go by which series grows: a server with TLS 1.2 is counted at its first connection, and a later one that resumes the session is not counted again.
3. A connection to an older server then fails, and the feature that needs it fails with it: sign-in through an identity provider, calls to an upstream, the audit sink. If it is Vault, the key service that signs, Postgres, or an audit sink that Postgres is checked against at start (the [rollback reference](../reference/config.md#store)), attenuo does not start. A proxy with an `https://` URL in `HTTPS_PROXY` needs the group too, and its connection is counted beside the one that goes through it.

What this does not do:

- It does not change certificates. The server's certificate and those of clients are RSA, ECDSA (P-256 or P-384) or Ed25519, which a quantum computer could forge. That matters while a connection is being made, not for recorded traffic.
- It does not change tokens or the audit log. Their signatures are not post-quantum yet ([ADR-0048](../decisions/0048-post-quantum-cryptography.md)).
- When a proxy or a load balancer ends TLS in front of attenuo, the key exchange with the clients is that proxy's.

The first message of such a connection is larger than before, about 1.6 KB, and no longer fits one network packet. TLS allows this, but some old firewalls and TLS inspection devices drop it. If a connection attenuo makes hangs or is reset after an upgrade while `openssl s_client -groups X25519` to the same address works, a device on the path is the likely cause and needs an update.

#### Client certificates

With `client_certificates = "optional"` in `[server.tls]`, agents and PEPs can authenticate with a TLS client certificate instead of a secret or a key: a self-signed one pinned by its thumbprint (RFC 8705 `self_signed_tls_client_auth`), or one a CA issued, such as a SPIFFE X.509-SVID (`tls_client_auth`). [Identity providers](identity-providers.md#tls-client-certificates) shows how to set up both.

- "Optional" means the server asks every client for a certificate and never requires one. A client without a certificate connects as before.
- The handshake only proves that the client holds the certificate's private key. It does not check a chain, an issuer or the dates. Each request then decides, against the lists in force, whether the certificate authenticates the client its `client_id` (or `pep_id`) names. So `attenuo admin agent reload` also applies to connections that are already open.
- The default is `"off"`: the server asks for nothing. A `tls_client_cert_sha256`, `tls_client_ca_pem_path` or `tls_client_spiffe_bundle_url` on an entry refuses to start unless the listener asks for certificates.
- With a CA, attenuo reads the CA file at start and at every `attenuo admin agent reload`. When SPIRE (or your CA) rotates its CA certificates, write the new bundle to the file and reload. Or, with SPIRE, set `tls_client_spiffe_bundle_url` instead of the file: attenuo fetches the CAs from SPIRE's bundle endpoint and refreshes them every 300 seconds at most, with no reload ([X.509-SVIDs with the bundle from SPIRE](identity-providers.md#x509-svids-with-the-bundle-from-spire)). The server then needs outbound HTTPS to the bundle endpoint (the `https_web` profile, or SPIRE's default `https_spiffe` profile with a bootstrap bundle file and a state file whose directory must survive a restart: [ADR-0034](../decisions/0034-https-spiffe-bundle-endpoint.md)); watch `spiffe_bundles_unusable` and `spiffe_bundle_age_seconds`. When a refresh is due and the endpoint hangs, the requests that need the bundle wait for the fetch, up to about 6 seconds (the 5 second fetch timeout and a second of margin), also those that would have a usable last good bundle; after the failed fetch the last good bundle is used without waiting until the backoff ends. An AuthZEN batch that names two such PEPs can wait twice.
- **A proxy that ends TLS hides the certificate.** On this listener attenuo never reads `Client-Cert`, `X-Forwarded-Client-Cert` or any other header for it. Clients must reach attenuo's own TLS listener: directly, or through a load balancer or ingress that passes TCP through (layer 4, TLS pass-through). Or let the proxy forward the certificate to a listener of its own: see [forwarded client certificates](#forwarded-client-certificates).
- There is no OCSP check. An entry with a CA can list CRL files, read at start and at every reload ([CRL files](../reference/config.md#crl-files)). By default (`tls_client_crl_missing = "refuse"`) every CA in a certificate's path needs its CRL listed, or the certificate is refused. That includes an intermediate CA the clients send in their chain: also put its certificate in `tls_client_crl_issuer_pem_path`. Tokens are bound to the certificate only with `[token] tls_client_certificate_bound_access_tokens`.
- A certificate on the connection makes a `client_id` (or `pep_id`) a client credential. So under `[token] actor_auth = "actor_token"`, a request that sends `client_id` over a connection with any certificate is refused with `client_auth_not_accepted`. Under `"either"`, a request that sends an actor token and `client_id` is refused with `client_authentication_failed` when the certificate is not pinned for that id. A client that uses an actor token should leave `client_id` out, or not present a certificate.

Only the main listener speaks TLS. `[admin] listen`, `[admin_ui]` and `[metrics]` stay plain HTTP. Keep them on loopback or a private network, and reach them over an SSH tunnel.

No `[server.tls]` key can be set from an environment variable, also when the file has the section. Every TLS setting, `client_certificates` and `key_exchange` included, is in the config file. See [ADR-0018](../decisions/0018-native-tls-listener.md) for the decision and what is not done yet.

Embedders: `attenuo_server::run` and `serve` speak TLS. `attenuo_server::serve_until` never does. A router built from a config with `[server.tls]` answers `500` to every request that did not come over TLS, so it is not served in cleartext by mistake. attenuo's HTTP clients use the `rustls` provider of the process: attenuo installs its own at the first client it makes, and keeps yours when your program installed one before. Yours then decides which key exchange groups those clients offer.

#### Health checks, the image and the CLI

With `[server.tls]` the main listener answers no plain HTTP, so every check of it must change.

- **Probes and health checks** must use `https://`. A checker that verifies the certificate must use a name that is in the certificate, and must trust its CA. Kubernetes `httpGet` probes with `scheme: HTTPS` do not verify the certificate, so they work with any certificate.
- **The image's built-in `HEALTHCHECK` fails.** It runs `attenuo --server http://127.0.0.1:8080 health`, which is plain HTTP. Turn it off or replace it. With `docker run`, pass `--no-healthcheck`, or `--health-cmd` with your own check. In a compose file, set `healthcheck: { disable: true }`, or your own `test`. A replacement inside the container can only use the CLI (the image has no `curl`). See the next point for the command.
- **The `attenuo` CLI needs the CA for a private certificate.** By default it trusts the public web PKI roots built into it, so with a certificate from a public CA, give it the `https://` name in the certificate and nothing else. With a certificate from a private CA, give it that CA's certificate with `--tls-ca-cert` or `ATTENUO_TLS_CA_CERT`. It then trusts only that file for `--server`, `--admin-server` and a `--jwks` URL, not the public roots. For a JWKS on a host with a public certificate, save it to a file and pass `approval verify --jwks <file>`. The name in `--server` must still be one of the certificate's names. For a check inside the container, put `127.0.0.1` in the certificate's names, or map the certificate's name to `127.0.0.1` with `--add-host` (compose: `extra_hosts`).

  A self-signed server certificate also works as its own `--tls-ca-cert`, but only if it is not a CA certificate. A plain `openssl req -x509` makes a CA certificate (`CA:TRUE`), and the CLI refuses it as a server certificate (`CaUsedAsEndEntity`). Add the `basicConstraints` line, and the names the CLI will use:

  ```sh
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout server.key -out server.crt -days 90 -subj "/CN=attenuo" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "subjectAltName=DNS:attenuo.example.com,IP:127.0.0.1"
  chmod 600 server.key
  attenuo --server https://127.0.0.1:8443 --tls-ca-cert server.crt health
  ```

  A health check override for the `[server.tls]` example above (port 8443), with the CA mounted next to the server's own files and the same timeout as the image's own check:

  ```sh
  docker run --health-cmd \
    'attenuo --server https://127.0.0.1:8443 --tls-ca-cert /etc/attenuo/tls/ca.pem health --timeout 3' ...
  ```

  In a compose file: `healthcheck: { test: ["CMD", "attenuo", "--server", "https://127.0.0.1:8443", "--tls-ca-cert", "/etc/attenuo/tls/ca.pem", "health", "--timeout", "3"] }`. The CA file holds no secret: it is the public certificate of the CA. Admin commands also work when the server has `[admin] listen`: the CLI sends every `/admin/*` request to `--admin-server` (`ATTENUO_ADMIN_SERVER`), and that listener stays plain HTTP. An agent pinned by a client certificate passes it with `--tls-client-cert` and `--tls-client-key` ([TLS client certificates](identity-providers.md#tls-client-certificates)). If the CLI goes through an `https://` proxy (`HTTPS_PROXY=https://...`), the proxy's own certificate must also chain to `--tls-ca-cert`. The Python and TypeScript SDKs take the CA as `tls_ca_cert` and `tlsCaCert`, and trust only it for the attenuo server. Unlike the CLI, Python reaches an `https://` proxy with httpx's default roots and without the client certificate, and the TypeScript options use no proxy.
- **The Helm chart does not support `[server.tls]`.** Its startup, liveness and readiness probes use plain HTTP on the `http` port, so the pod fails its startup probe and is restarted. Use TLS at an ingress or gateway with the chart, as it documents.

#### The key file's mode

On Unix the server checks the key file's owner and mode, as read from the open file. It follows PostgreSQL's rule for `ssl_key_file`:

- The file must be owned by the user the server runs as (its effective uid) or by root. Any other owner is refused.
- Others may never have any access.
- The group may never write or execute.
- If root owns the file, the group may read it: mode `0640` or `0440` at most.
- If the server's user owns it, the group gets nothing: mode `0600` or `0400` at most.

The server refuses any other file and says which rule failed. The image runs as uid `10001`.

- **A file on the host**: `chown 10001 server.key && chmod 600 server.key`. Or let root own it with the server's group: `chown root:attenuo server.key && chmod 640 server.key`. A bind mount keeps that mode and owner.
- **Docker Swarm secrets**: set `mode: 0400` and `uid: "10001"` in the service's `secrets` entry. A Compose file outside Swarm mounts the host file as it is, so set the mode on the host.
- **Kubernetes Secrets**: set `defaultMode: 0440` on the volume (or `mode` on the item) and `fsGroup` to the server's group in the pod's `securityContext` (the image's group is `10001`). Kubernetes normally makes the Secret's files owned by root with the `fsGroup` group, so the server reads the key through its group, and the rule above accepts it. This was not tested here. Do not use `defaultMode: 0400` without `fsGroup` for a non-root server: the root-owned file is then unreadable.

#### What TLS costs

- Each new connection costs the server CPU: a key exchange and a signature. RSA keys cost much more than ECDSA. Use an ECDSA P-256 key.
- There is no session resumption, so every new connection pays the full handshake. Clients that keep connections alive pay it once.
- There is no cap on concurrent connections or handshakes, as on the plain listener. The `[limits]` in-flight cap counts requests, not connections, so it does not bound handshakes.
- A connection can be held for up to twice `header_read_timeout_seconds` before it sends a request: once for the handshake, once for the headers.
- With `client_certificates = "optional"`, a client can send up to 64 KiB of certificate data in its handshake (the largest handshake message rustls takes). The server keeps it for as long as the connection is open, whether or not the certificate authenticates anyone.

So a flood of new connections can still use up CPU and file descriptors. A front proxy or a connection limit at the network level is still the defence against that.

### Forwarded client certificates

When TLS ends at a reverse proxy, attenuo never sees the client's certificate. `[server.forwarded_client_cert]` lets the proxy pass it on in the RFC 9440 headers `Client-Cert` (the client's certificate) and `Client-Cert-Chain` (its intermediates), to a listener that does nothing else.

**Read this first.** attenuo cannot check these headers. Whoever can send `Client-Cert` to the forwarding listener can claim any certificate, and so be any agent or PEP that authenticates with one. attenuo does not see the handshake either: it trusts the proxy to have checked that the client holds the certificate's key. Use the native listener (`[server.tls] client_certificates = "optional"`, above) when clients can reach attenuo directly or through a TCP pass-through. Use forwarding only when TLS must end at the proxy.

```toml
[server]
listen = "127.0.0.1:8080"
public_url = "https://attenuo.example.com"

[admin]
# The admin API needs a listener of its own behind a public name (see above).
listen = "127.0.0.1:9102"

[server.forwarded_client_cert]
# Plain HTTP. Bind it where only the proxy can reach it.
listen = "127.0.0.1:8444"
# The proxy's own addresses. Required. Nothing wider than /8 (IPv6: /32).
trusted_peers = ["127.0.0.1/32"]
```

The fences:

- **A listener of its own.** The headers are read on `listen` only. It serves only these routes: `POST /token`, `POST /token/renew`, `POST /access/v1/evaluation`, `POST /access/v1/evaluations`, `POST /access/v1/search/action`, `/mcp/{server}`, `/approvals/{id}`, `GET /.well-known/jwks.json`, `GET /.well-known/attenuo-key-certificates.json`, `GET /.well-known/attenuo-audit-keys.json`, `GET /.well-known/authzen-configuration`, the OAuth discovery documents under `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server` (when `[oauth_discovery]` is on), `GET /healthz` and `GET /readyz`. Every other path, `/admin/*` and `/ext-authz/v1/mcp/{server}` included, answers there as an unknown path (`404`). The console and metrics are never there. Point the proxy's backend at it.
- **Listed peers only.** A connection whose TCP peer address is not in `trusted_peers` gets `403 forwarded_peer_not_trusted` for every request, before routing, and is closed. `X-Forwarded-For` and similar headers are not read for this.
- **Refused everywhere else.** While the section is set, a request with either header on the main, admin, console or metrics listener is refused with `400 client_cert_header_not_accepted` and logged at warn. A client that tries to claim a certificate there, or a proxy pointed at the wrong port, shows up at once. Without the section the headers are ignored, as before.
- **One source per listener.** The forwarding listener never speaks TLS; the TLS listener never reads the headers. You may set both `[server.tls]` and this section: each request has one possible source.
- **Strict headers.** One `Client-Cert` line with one `:base64:` item, an optional `Client-Cert-Chain` line with at most 4 items, standard base64, at most 16 KiB per certificate. Anything else is `400 client_cert_header_malformed`, an empty `Client-Cert:` too: a proxy must leave the header out for a client without a certificate, or every such request is refused.
- **The same checks.** The certificate is checked exactly as one from attenuo's own handshake: `tls_client_cert_sha256` or `tls_client_ca_pem_path` on the entry, the same one answer for every refusal. Audit records say `"source": "forwarded"`.
- **Not from the environment.** No key of the section can be set by an `ATTENUO__...` variable. `listen` and `trusted_peers` are read at start only; changing them needs a restart.

**The proxy MUST** run in HTTP mode, remove every `Client-Cert` and `Client-Cert-Chain` header the client sent, and set them only from its own TLS handshake, only when the client presented a certificate. A proxy that passes on the client's copy lets anyone be anyone, and attenuo cannot tell. A proxy in TCP mode (layer 4) that ends TLS passes the client's bytes as they are, headers included: then **every client can claim any certificate**. The same is true when the lines that remove the headers are left out or do not run. attenuo cannot detect either mistake without a shared secret between the proxy and attenuo, which this design avoids: it would be one more secret to provision, rotate and leak, which is what certificates were meant to remove. A fixed marker header would not do, since a client of a TCP-mode proxy can send it too.

**What a reachable forwarding listener means.** Every process that can open a connection from a listed address can claim any certificate. With `127.0.0.1/32` that is every process on the host, not only the proxy. So run attenuo and the proxy where nothing else runs, or bind the listener to an address only the proxy reaches (a private interface, or the pod network of a sidecar proxy), and list only the proxy's address. A compromised proxy is a compromise of every certificate client.

Other things change behind a proxy:

- **Rate limits.** On the forwarding listener every client has the proxy's address, and attenuo cannot tell them apart. There `[limits] token_unauthenticated_requests_per_minute` counts the `/token` requests that authenticate nobody in one bucket per proxy address, as when the proxy pointed at the main listener (apart from that address's bucket on the other listeners). Once the bucket is over its limit, every `/token` request is refused with `429` before any work, except one that carries a forwarded certificate and a client id and no other credential (no secret, no client assertion, no Basic credentials, no actor token): it runs, and gets `429` afterwards if the certificate authenticated nobody. So guessing secrets through the proxy is limited, with or without a made-up certificate; a made-up certificate earns nothing; and a flood of failing requests does not lock out agents that authenticate by certificate. The cost: agents that authenticate by secret behind the proxy share that one bucket, as before this listener existed, and over the limit each request with a certificate costs one client authentication (a pin compare, or a CA check, which the shared cache below answers again for a known certificate). **Still limit `/token` per client address at the proxy**; the recipe below does. On every other listener the limit is per peer address, whatever certificate a request carries.
- **CA check cost.** The CA check for `tls_client_ca_pem_path` (and for `tls_client_spiffe_bundle_url`, per set of roots in force) keeps its answers per certificate and intermediates, shared by the requests that forward exactly the same bytes (at most 256 certificates, the oldest dropped first), with the same rules as the native listener's per-connection cache.
- `[server] public_url` must be the proxy's `https://` URL.
- **ext_authz.** With the section set, a gateway that calls `/ext-authz/v1/mcp/{server}` on the main listener and copies the agent's `Client-Cert` header into its check request gets `400 client_cert_header_not_accepted`. Do not forward that header in the check (in agentgateway, leave it out of `includeRequestHeaders`). `/ext-authz/...` is not served on the forwarding listener.

#### HAProxy

The recipe is [`deploy/haproxy/forwarded-client-cert.cfg`](https://github.com/attenuo-dev/attenuo/blob/main/deploy/haproxy/forwarded-client-cert.cfg). Use it as it is and set its four environment variables. It is shown here in full; a test checks that this copy and the file are the same.

```haproxy
# HAProxy in front of attenuo's [server.forwarded_client_cert] listener: HAProxy ends TLS,
# asks each client for a certificate, and forwards the one from its handshake in the RFC 9440
# Client-Cert header. See docs/guides/deploying.md, "Forwarded client certificates".
#
# Use this file as it is and set these environment variables (HAProxy reads them in the
# quoted strings below):
#
#   ATTENUO_PROXY_BIND   where clients connect, for example :443
#   ATTENUO_PROXY_PEM    the proxy's own certificate and private key, in one PEM file
#   ATTENUO_CLIENT_CA    a PEM file of CA certificates: HAProxy names them to clients when it
#                        asks for a certificate. It accepts any certificate; attenuo decides
#                        whether it authenticates anyone.
#   ATTENUO_FORWARDING   attenuo's [server.forwarded_client_cert] listen address, for example
#                        127.0.0.1:8444
#
# Check it before use:  haproxy -c -f forwarded-client-cert.cfg
# A warning that "http-request" rules are ignored means the lines that remove the client's
# own Client-Cert headers are not running: then every client can claim any certificate.

global
    log stderr format short local0 info
    # No TLS session cache: a resumed session keeps the client certificate of the first
    # handshake without a new proof of the key. attenuo's own listener does not resume
    # sessions either. (no-tls-tickets on the bind line below turns off the other way.)
    tune.ssl.cachesize 0

defaults
    # HTTP mode is required. In TCP mode HAProxy passes the client's bytes as they are,
    # Client-Cert headers included, and ignores every http-request line below.
    mode http
    log global
    option httplog
    timeout connect 5s
    timeout client 30s
    timeout server 30s
    timeout http-request 10s

frontend attenuo_tls
    mode http
    # Ask for a client certificate and require none. The handshake proves that the client
    # holds the certificate's key; attenuo checks the certificate itself.
    bind "${ATTENUO_PROXY_BIND}" ssl crt "${ATTENUO_PROXY_PEM}" alpn h2,http/1.1 verify optional ca-file "${ATTENUO_CLIENT_CA}" ca-ignore-err all crt-ignore-err all no-tls-tickets
    # Required: remove every copy of both headers the client sent itself.
    http-request del-header Client-Cert
    http-request del-header Client-Cert-Chain
    # Set Client-Cert from this connection's handshake, only when the client sent a
    # certificate. A client without one gets no Client-Cert at all: attenuo refuses an empty
    # one (400). HAProxy cannot send the intermediates as an RFC 9440 list, so no
    # Client-Cert-Chain is set: put the issuing CA itself in the agent's CA file.
    http-request set-header Client-Cert :%[ssl_c_der,base64]: if { ssl_c_used } { ssl_c_der -m found }
    # attenuo sees every client behind this proxy as one address, so limit /token per client
    # address here: at most 300 requests a minute, then 429. An IPv6 client counts by its
    # /64, as attenuo counts IPv6 peers. Raise it for many agents behind one NAT address.
    stick-table type ipv6 size 100k expire 60s store http_req_rate(60s)
    http-request track-sc0 src,ipmask(32,64) if { path /token }
    http-request deny deny_status 429 if { path /token } { sc_http_req_rate(0) gt 300 }
    default_backend attenuo_forwarding

backend attenuo_forwarding
    mode http
    server attenuo "${ATTENUO_FORWARDING}"
```

Before you send traffic through it:

1. Run `haproxy -c -f forwarded-client-cert.cfg` with the variables set. It must say `Configuration file is valid` with no warning that `'http-request' rules [are] ignored`. That warning means HAProxy is in TCP mode and the lines that remove the client's headers are not running: every client can then claim any certificate.
2. **Required check.** From a client with no certificate, send a forged header through the proxy and expect `401` with `"code": "client_auth_missing"`, never a token:

   ```sh
   curl -s https://attenuo.example.com/token -H 'Content-Type: application/json' \
     -H "Client-Cert: :$(openssl x509 -in coder.crt -outform DER | base64 -w0):" \
     -d '{"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange","subject_token":"<a token>","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","actor":"coder","client_id":"coder"}'
   ```

Notes:

- `verify optional` with `ca-ignore-err all crt-ignore-err all` passes on any certificate whose key the client proved, as attenuo's own listener does. attenuo then checks the pin, or the chain and name. To let only certificates from your CA through the proxy, use `verify optional ca-file <your CA>` without the two `ignore-err` options, and add `{ ssl_c_verify 0 }` to the condition; then pinned self-signed certificates do not pass. This variant was not run here.
- **TLS session resumption.** HAProxy resumes TLS sessions by default (a session cache and TLS tickets), and a resumed session keeps the first handshake's client certificate without a new proof of the key, for as long as the session or ticket lives. attenuo's own listener does not resume sessions. The recipe turns resumption off, for the same behaviour: `tune.ssl.cachesize 0` in `global` and `no-tls-tickets` on the `bind` line (checked with HAProxy 2.8.30: with both, a second connection with the first one's session is a new handshake over TLS 1.2 and 1.3; without them, it is resumed and HAProxy forwards the first certificate).
- **Per-address limit.** The recipe answers `/token` with `429` after 300 requests a minute from one client address (a stick table; an IPv6 client counts by its /64), since attenuo sees only the proxy's address. It counts every `/token` request, those of agents that authenticate too, and refused requests keep counting, so a client that keeps retrying stays refused until it slows down. Raise it for busy agents or many agents behind one address.
- HAProxy cannot send the chain as an RFC 9440 list (`ssl_c_chain_der` is one blob), so it sends no `Client-Cert-Chain`. For a certificate from an intermediate CA, put the intermediate CA's certificate in the entry's `tls_client_ca_pem_path`. With only the root there, the check fails (`chain_invalid` in the debug log).
- HAProxy's request buffer (`tune.bufsize`, 16 KiB by default) holds the whole request head, so it bounds the size of the client certificate it can forward. A certificate of a few KiB fits; raise `tune.bufsize` in `global` for larger ones.
- **What was run.** `scripts/haproxy-forwarded-smoke.sh` (not part of CI) runs the file above as it is, with HAProxy 2.8.30 (Ubuntu 24.04) and `attenuo-server`, on 127.0.0.1, over HTTP/1.1 and over HTTP/2 to HAProxy. On 2026-11-24: `haproxy -c` valid with no warning; a pinned self-signed certificate and a certificate from an intermediate CA got tokens; a stranger's certificate with coder's id got `401 client_authentication_failed`; forged `Client-Cert` and `Client-Cert-Chain` headers from a client without a certificate got `401 client_auth_missing`, and from a client with the stranger's certificate `401 client_authentication_failed`; a forged, malformed `Client-Cert-Chain` next to a good certificate was removed (`200`); a direct request from `127.0.0.2` to the forwarding listener got `403`; the header on the main listener got `400`; no TLS 1.2 or 1.3 session was resumed; the 301st `/token` request of a minute from one address got HAProxy's `429`; the log named `client_cert_source="forwarded"`.

nginx exposes the certificate as URL-encoded PEM (`$ssl_client_escaped_cert`), not as an RFC 9440 byte sequence, and cannot make one without a script module. Envoy's default header is its own `x-forwarded-client-cert`, which attenuo does not read. Neither was tested here. [ADR-0021](../decisions/0021-forwarded-client-certificates.md) has the decision.

## Load limits

attenuo is an inline, fail-closed decision point: when it is down or swamped, every agent's calls fail. Denial of service is still outside the [threat model](../spec/threat-model.md), but `[limits]` ([reference](../reference/config.md#limits)) gives one process some basic protection, all of it in-process and per server (one replica):

- **In-flight cap.** `max_in_flight` (default 1024) requests are handled at once on the main listener; the next gets `503` `overloaded` with `Retry-After: 1` at once instead of waiting in a queue. `/healthz` and `/readyz` are never refused, so a busy server is not restarted for being busy. A streamed MCP answer stops counting once its headers are sent. The admin listener (`[admin] listen`) is not counted, which keeps revocation reachable while the main listener sheds. With tenancy on (experimental) the same holds for a revoke inside a tenant: each tenant has two places kept for its revokes, one set for all listeners, but on the main listener a revoke needs a place of `max_in_flight` too.
- **Long request bodies.** `max_body_values` (default 100,000) is the most JSON values one body may have; more is `413`. Long bodies share a room, and one that finds none is `503` `overloaded`: at the default limits, by calculation, the bodies of the requests whose handlers run take at most about 3.2 GiB of memory ([the numbers](../reference/config.md#long-request-bodies)). If your agents send large tables, raise it and give the process more memory; if the process has little memory, lower it. If many of them send long bodies at the same time and get `503`, raise `long_body_rooms` (default 1): each step is about 2 GiB more.
- **Streams and long answers.** `[proxy] max_streams` (default 4096) response streams are open at once, at most `max_streams_per_principal` (128) of one run; the next is `503` `overloaded` or `429` `too_many_streams`. A quarter of each is for calls and never for listen streams. One user can have many runs, and 32 runs with all their streams open fill a server: [open streams](../reference/config.md#open-streams) says what is refused then, which metrics show it, and how to end it. Long answers of the upstreams share places and wait at the upstream until one is free: by calculation they take at most about 3 GiB of memory together at the default limits, and about 610 MiB more for each tenant beside the default one. Streams whose upstreams sent much at once take about 1 MiB each, 4 GiB for all 4,096. With the long request bodies above, the bounds of a server without tenancy add up to about 10.2 GiB. Size the machine by [that number and what comes beside it](../reference/config.md#long-answers), or lower the limits. A client that does not take a long answer within `upstream_response_timeout_seconds` loses the connection.
- **Deadlines.** Headers must arrive within `header_read_timeout_seconds` (30), which also closes idle kept-alive connections; bodies within `request_body_timeout_seconds` (30, else `408`); every answer except `/mcp/{server}` (a tenant's `/t/{tenant}/mcp/{server}` too) and `/admin/*` within `request_timeout_seconds` (60, else `503`). The proxy keeps its own upstream deadlines (`[proxy] upstream_connect_timeout_seconds`, `upstream_response_timeout_seconds`), and its streams stay open for as long as their leases are live.
- **Rate limits per caller, off by default.** `mcp_requests_per_minute` per run, `authzen_search_requests_per_minute` (AuthZEN action search) per run and `token_requests_per_minute` per authenticated agent. Over the limit: `429` with `Retry-After`. Start at a few times the busiest legitimate rate and watch `requests_rate_limited_total`.
- **Limits on failed sign-ins, on by default.** `token_unauthenticated_requests_per_minute` (default 1200) counts `POST /token` requests that authenticate no agent, and `admin_failed_auth_per_minute` (default 60) counts admin bearer tokens that are no admin credential, each per peer address. A request that signs in is never counted. Past either limit every such request from the address is `429` until its minute ends, a right credential's too, so a guess past the limit learns nothing. attenuo reads the TCP peer address, never `X-Forwarded-For`: behind a reverse proxy, a load balancer or a NAT every caller shares one address, and so one count. The defaults leave room for that, since only failures count; if many agents behind one address can fail at once (a secret rotated before the agents have it), raise the token limit, or set it to `0` and limit per client address at the proxy. The admin limit has no exemption for loopback: with a reverse proxy on the same host every caller is loopback. Put the admin API on a listener of its own (`[admin] listen`) so agents and the internet do not share its count (the [forwarding listener](#forwarded-client-certificates) has its own rule for the token limit).
- **A tenant's own reloads, on by default.** With tenancy on (experimental), `tenant_reloads_per_minute` (default 10) bounds how often the admins of one tenant can have the server read the tenant's keys again, and, counted apart, its policies. Your own reloads are not counted, the tenants reload among them, so you can always act.
- **Budget of an upstream's own messages, on by default.** `upstream_messages_per_minute` (default 600) bounds how many requests and notifications one upstream sends on its own, and errors with a null or missing `id` or in answer to a request that got no decision, that the server records per run in a minute, each one an audit record. Past it they are withheld, not relayed, until the minute ends. Watch `proxy_upstream_messages_withheld_total`: if an honest upstream reaches the budget, raise it or mark its chatty methods trusted in the catalog. Each node of a cluster counts on its own.
- **Set `authzen_search_requests_per_minute` when agents can reach `/access/v1/search/action`.** The caller of a search chooses the arguments, so without a limit a run can try argument values against your policy as fast as the server answers. Each search writes one `search` audit record, so you can see it happen, but nothing stops it ([action search](../reference/authzen.md#action-search), SR-117). The limit counts per run (also for a PEP sending an unsigned chain), after authentication; evaluations are not counted by it. Set it, as the others, at a few times the busiest legitimate run's search rate; a run that meets it shows in `requests_rate_limited_total{limit="authzen_search"}`.

Your reverse proxy or load balancer is still the place for connection limits per client address and for limits across replicas; attenuo does not read `X-Forwarded-For`.

**Threads per tenant** (with tenancy on, which is experimental). Each tenant's `[approvals.notify]` and `[leases.notify]` run two threads each, each `[[audit.export]]` sink one, and `[audit.sink]` one more per tenant chain once it had a checkpoint: up to seven for a tenant with both notifiers and two sinks, on every node, a standby included (there they wait and deliver nothing). The lanes of `[audit.sink]` share one more, and up to 256 for a short time while they look up the receiver's name. Size the process's thread limit (`ulimit -u`, the container's `pids` limit) for the tenants you serve. Size the limit of open files too (`ulimit -n`, `LimitNOFILE=` in a systemd unit): count about five for each thread of a notifier or an export sink. The threads of `[audit.sink]` have at most about 384 connections open together: 256 of them send at once, the others wait for their turn. Many systems allow a process 1,024 by default, and a node that has no more of them takes no new connection. A removed or disabled tenant's threads stop; its lane of `[audit.sink]` after at most 60 seconds ([tenant notifiers and export sinks](../reference/config.md#the-tenant-file-tenanttoml)).

## Admin operators

Give each person who operates the server a token of their own, with the least role they need ([ADR-0016](../decisions/0016-admin-operators.md), [config](../reference/config.md#adminoperators)):

```sh
attenuo admin operator new --name alice --role operator
```

prints a new token once and the entry to add to the config file:

```toml
[[admin.operators]]
name = "alice"
token_sha256 = "<64 lowercase hex characters>"
role = "operator"
```

Then run `attenuo admin operator reload` (role `admin`): the server re-reads `[[admin.operators]]` from its config file and puts them in force without a restart (a restart works too). Hand the token to alice over a secure channel; the file keeps only its SHA-256. `viewer` reads (the audit log, its export, leases, policies, approvals), `operator` also revokes leases and decides approvals, `admin` does everything (policy, operators and agents reload, budget refunds, the dev root mint). A role too low gets 403 `admin_role_insufficient`. `GET /admin/whoami` (and the console's header) says which operator a token is. In the audit log, each admin action and operator approval names `urn:attenuo:admin:<name>`.

- Every token is compared, as a SHA-256 digest, in constant time against every credential; with no credential configured `/admin` answers 403 rather than opening.
- `[admin] token` still works as before: it is the operator `admin` with role `admin`, recorded as `urn:attenuo:admin`, so its records do not say which person used it. It sits in the config file in clear text (or comes from `ATTENUO_ADMIN_TOKEN`). Treat the file as a secret either way: mode 0600, not in the image, not in the repository, not in a CI log. In Docker or Kubernetes, mount the whole file from a secret. Once everyone has an operator entry, remove `[admin] token`.
- Operators pass their token to the CLI with `ATTENUO_ADMIN_TOKEN`, `--admin-token-stdin` or `--admin-token-file`. `--admin-token` still works but prints a warning, since command-line arguments show up in process listings (`ps`, `/proc/<pid>/cmdline`) and shell history. The same goes for an agent's client secret (`ATTENUO_CLIENT_SECRET`, `--client-secret-stdin`, `--client-secret-file`).
- **A leaked operator token:** remove its entry from the config file (or set its `expires_at` to a time in the past) and run `attenuo admin operator reload`. The token's next request is refused (401); requests it already had in flight finish. The reload's answer and its `admin.operators.reload` audit record name the operator removed or changed. This works while Vault is down too (see [When Vault is down](#when-vault-is-down)): a reload that only removes operators, lowers a role or brings an expiry forward is applied, and its record goes into the checkpoint slack. Then look in the audit log for what the token did (`attenuo audit tail --subject urn:attenuo:admin:<name>`). A leaked `[admin] token` is not reloaded: change it (or `ATTENUO_ADMIN_TOKEN`) and restart.
- **Expiry:** give a token a lifetime with `attenuo admin operator new --expires-in 30d` (or `--expires-at <RFC 3339>`), which writes `expires_at` into the entry. After it the token gets 401 `admin_credential_expired`; the entry stays harmless in the file, and the server warns about it at startup and on each reload until you remove it.
- **Rotation without a gap:** add a second entry for the same person (`alice-2`) with a new token, reload, switch, then remove the old entry and reload again.
- A reload that would leave no working `admin` credential (no `[admin] token` and no unexpired operator with role `admin`) is refused, and so is a file that does not parse or breaks a rule; the operators in force stay as they were. A server started without a config file (one that builds its configuration in code) has nothing to reload.
- Do not hand an admin token to agents. Even a `viewer` token reads every audit entry. Agents use delegation tokens only.
- Whoever can edit the config file, or set `ATTENUO_ADMIN_TOKEN` in the server's environment, can make themselves an admin. There is no login, no second factor and no per-operator rate limit; the [threat model](../spec/threat-model.md) (A8) lists what is and is not covered.

## Adding or rotating an agent without a restart

`[[agents]]` and `[[peps]]` can change while the server runs. Edit the config file the server was started with, then run:

```sh
attenuo admin agent reload
```

(role `admin`; `POST /admin/agents/reload`). The server re-reads both lists, checks them as it does at startup and puts them in force at once. Each request authenticates against one snapshot: the old lists or the new ones, never a mix. The answer lists the ids added, removed and changed, with a SHA-256 of each new list. The `admin.agents.reload` audit record names the operator who reloaded; of its arguments (the path, the ids, the list digests and `restart_needed`) it keeps only a digest, so keep the command's output, or the server log, if you need the ids later. A file that does not parse, or a list that breaks a startup rule, is refused with the startup message (`agents_invalid`), and nothing changes.

Two more refusals guard against reloading the wrong file. A file that leaves `[[agents]]` or `[[peps]]` empty while the server has entries is refused (`agents_reload_empties`), because an empty or cut-off file reads that way; pass `--allow-empty` when you mean it. A file whose `[issuer]` (its key files aside) or `[audit]` differs from the running config is refused (`config_file_mismatch`), because it may be another server's file; pass `--allow-mismatch` to reload its lists anyway. Warnings go to stderr and the command still exits 0, so read them.

- **Add an agent:** add its entry and reload. It can authenticate with its next request. If it also needs a `[[root_grants]]` entry or a `client_ids` key in `[[idps]]`, those take a restart: the reload does not apply other sections, and its answer names each one that differs from the running config in `restart_needed`.
- **Rotate a secret:** put the new `secret_sha256` in the entry and reload. The old secret is refused from the next request on, so update the agent first or right after. For a key (`jwks`), there is no gap: add the new key with a new `kid`, reload, move the agent to it, then remove the old key and reload again. For keys at a `jwks_url`, there is nothing to reload: publish the new key next to the old one, move the agent to it, then remove the old key. The new key works within 30 seconds at most (an unknown `kid` fetches the set again, at most once per 30 seconds, and anyone can use that allowance up with made-up `kid`s), so publish it at least 30 seconds before the agent first signs with it. The removed one stops working at the latest `jwks_ttl_seconds` (default 300) after the last fetch. Changing the URL itself takes a reload, and the keys from the old URL stop working for every request that starts after the reload answered.
- **Remove a compromised agent:** delete its entry and reload. It can no longer authenticate with its secret or key. That does not always stop new tokens: with `[token] require_actor_auth = false` an exchange can still name it as the actor without credentials, and an `[[actor_trust]]` entry that maps a workload to its id still lets it in with an actor token. Changing either takes a restart, and the reload warns about both. Tokens it already has are not revoked by the reload and keep working, and renewing, until they expire. So revoke them too: `attenuo lease revoke --user <SUB>` or `--chain-id <ID>`, or `attenuo lease revoke <LEASE>` for one chain (see [Revoking during an incident](#revoking-during-an-incident)).

## Key rotation

The server signs every token with the Ed25519 key named by `[issuer] private_key_pem_path`. Each token's JOSE header carries a `kid`: the first 16 bytes of the SHA-256 of the key's SubjectPublicKeyInfo DER, base64url-encoded (22 characters). `/.well-known/jwks.json` lists every key the server trusts for tokens, signing key first, each with its `kid`.

Rotation has an overlap period. Retired keys listed in `[issuer] previous_key_paths` stay trusted for verification and in the JWKS, but never sign. Tokens signed before the switch keep working until they expire, and can still be exchanged for children.

```toml
[issuer]
private_key_pem_path = "/etc/attenuo/issuer-2.pem"          # signs from now on
previous_key_paths   = ["/etc/attenuo/issuer-1.pem"]        # verify only
```

To rotate:

1. Generate the new key: `openssl genpkey -algorithm ed25519 -out /etc/attenuo/issuer-2.pem`, then `chmod 600` it. (At startup the server also generates a key if the path does not exist. A reload does not.)
2. Edit the config: point `private_key_pem_path` at the new file and add the old file to `previous_key_paths`. A previous key file may be the old private key or just its public key (`openssl pkey -in issuer-1.pem -pubout -out issuer-1.pub`); only the public half is used, so prefer the public file and archive the private one.
3. Run `attenuo admin key reload` (role `admin`; `POST /admin/keys/reload`), or restart the server. The reload prints the old and new `kid` and the verifying keys. Check `/.well-known/jwks.json` lists both. With several replicas, or verifiers that cache the JWKS, use the two steps below instead.
4. Wait at least the longest token lifetime (`[issuer] max_ttl_seconds`, which is `default_ttl_seconds` unless set) plus `clock_skew`. By then every token signed by the old key has expired, and so has every child rooted under it.
5. Move the old public key from `previous_key_paths` to `previous_audit_key_paths`, and reload. It leaves the JWKS and verifies no token any more, and the audit checkpoints and anchors it signed keep verifying:

   ```toml
   [issuer]
   private_key_pem_path     = "/etc/attenuo/issuer-2.pem"
   previous_audit_key_paths = ["/etc/attenuo/issuer-1.pub"]    # the audit log only
   ```

   The reload warns that tokens of the old key no longer verify. After step 4 there are none. Then destroy the old private key. An old key may also stay in `previous_key_paths`, but whoever has a copy of its private half can then still sign tokens that verify.

`/.well-known/attenuo-audit-keys.json` lists every key that verifies the audit log, those of both lists. Save it with each export and archive, and use it as the `--jwks` file of `attenuo audit verify` ([HTTP API](../reference/http-api.md#keys-of-the-audit-log)).

You can remove the old key from `previous_audit_key_paths` only when nothing you keep was signed by it: the reload refuses while the live audit log holds a checkpoint or anchor it signed (`keys_reload_drops_audit_key`). In practice that is after `attenuo audit prune` has removed every entry from its time and a newer anchor covers them. The check cannot see archives, exports or checkpoints already shipped by `[audit.sink]`. So before you remove a key, save a copy of `/.well-known/attenuo-audit-keys.json` with each archive and export, or keep the key.

### Rotation with replicas or cached JWKS

Each replica reloads on its own, and a verifier that caches the JWKS may not see a new key at once. A token signed by the new key on one replica would then fail on another. Rotate in two reloads, neither of which needs an override:

1. Publish the new key first, and keep signing with the old one. Set `previous_key_paths` to the new public key and leave `private_key_pem_path` as it is:

   ```toml
   [issuer]
   private_key_pem_path = "/etc/attenuo/issuer-1.pem"          # still signs
   previous_key_paths   = ["/etc/attenuo/issuer-2.pub"]        # published, verify only
   ```

   Reload every replica. The JWKS now lists both keys, old first. Wait until every cache has the new key (the JWKS cache time of your verifiers).
2. Swap: point `private_key_pem_path` at the new key and set `previous_key_paths` to the old public key, as in step 2 above. Reload every replica. Tokens of either key verify everywhere.

The reload swaps the signing key and the verifying keys in one step. Each request uses one set of keys from start to end. New tokens, approval tokens, audit checkpoints and prune anchors are signed with the new key. Only the key settings are read from the file; other sections that differ are named in the answer as needing a restart. Three things keep the key the server started with until a restart, when they are on: the DPoP nonces (`[token] dpop_nonce`), the subject digests of `[telemetry]` and `[logging] redact_subjects`, and the cookies of console sessions, sign-ins in progress and known browsers (`[admin_ui.oidc]`). The reload names them under `kept_until_restart`.

An environment variable wins over the file at a reload, as at startup. While `ATTENUO__ISSUER__PRIVATE_KEY_PEM_PATH` is set, editing `private_key_pem_path` in the file does nothing; the reload warns about it. Change the file the variable names, or unset it and restart.

The reload refuses, and changes nothing, when a key file cannot be read, is not an Ed25519 key of the right kind, or holds the same key as another file. It also refuses two mistakes that are easy to make:

- A new signing key without the current one in `previous_key_paths` (`keys_reload_drops_current`). That would make every live token fail at once. A place in `previous_audit_key_paths` does not help, since that list is for keys whose tokens have expired. Pass `--allow-drop-current` only for a key compromise.
- Verifying keys that leave out a key that signed an audit checkpoint or prune anchor the log still holds (`keys_reload_drops_audit_key`). That would make `audit verify` fail. Pass `--allow-drop-audit-key` only when you accept that. On the experimental Postgres store older deliveries to `[audit.sink]` that the key signed still count ([Postgres durability](postgres-durability.md#the-rollback-reference)). The current key always signs the audit log, so dropping it always needs both flags.

Notes:

- The originating-user block of a token (`ou_sig`) is signed once, at the root, and copied to every child. A child minted after the switch is signed by the new key but still carries an old-key `ou_sig` (its `ou_kid` names the old key), so the old key must stay trusted until the whole chain has expired. That is why step 4 waits for the longest chain, not for one token. Dropping the old key ends those children too, though the new key signed them.
- A token whose `kid` is not in the trusted set is rejected with `invalid_grant`, whatever its signature. Tokens issued by a version before `kid` existed carry no `kid` and are tried against every trusted key.
- Third parties that verify attenuo tokens offline should select the key by `kid` and refresh the JWKS when they see an unknown one. `attenuo token inspect --verify` fetches the JWKS and trusts every key in it.
- In an emergency (key compromise), skip the overlap: replace the key, leave the old one out of both lists of retired keys, and run `attenuo admin key reload --allow-drop-current --allow-drop-audit-key`. When the server is down, list the old key's `kid` in [`[issuer] dropped_audit_kids`](../reference/config.md#a-start-with-another-signing-key) and start it. (On the experimental Postgres store use the reload, because only a reload records when the key was dropped.) Every outstanding token stops verifying; agents re-run login and exchange. Then restart too, so the DPoP nonces and subject digests stop using the old key.

The audit log's hash chain does not depend on the issuer key, but its signed checkpoints and prune anchors do. Each one names the `kid` that signed it, and `audit verify` checks it against the server's public keys. So a rotation keeps `audit verify` passing as long as every key that signed a checkpoint or anchor you keep stays in `previous_key_paths` or `previous_audit_key_paths`. A reload refuses to drop such a key unless asked, and on SQLite [a start refuses](../reference/config.md#a-start-with-another-signing-key) a new signing key while the key of the newest checkpoint is in neither list. Old leases stay in the database but belong to tokens that no longer verify.

The PEM is the most sensitive file attenuo owns. Whoever has it can mint any token for any user. Back it up apart from the database, with the same care as any signing key. To keep it off the host altogether, see the next two sections.

## Holding the signing key outside the host

With `[issuer.vault]` the issuer key is an Ed25519 key in the Transit secrets engine of HashiCorp Vault, and attenuo asks Vault for every signature: each token, the originating-user block, each approval token, each audit checkpoint and each prune anchor ([ADR-0035](../decisions/0035-external-signer.md), [config](../reference/config.md#issuervault)). The private key never reaches the attenuo host, so a stolen disk, backup, image or core dump holds no signing key, and revoking Vault's token for attenuo ends its ability to sign at once. Tokens and checkpoints look exactly as they do with a key file, so the SDKs, third-party verifiers and `attenuo audit verify` need no change.

Vault is not trusted to say which keys are attenuo's. You pin the `kid` of each key version in `expected_kids`, and attenuo uses only those versions: the signing version must be pinned, and a version Vault lists that is not pinned is left out of the JWKS. attenuo also refuses a public key that is a point of small order or not canonically encoded, under which some signatures verify for any message. Every signature Vault returns is checked against the pinned version's public key before it is used; one that does not verify is refused and counted, never issued.

The Vault backend has been tested only against a fake Vault written from memory of the Transit API, not against a real Vault. `scripts/live-vault-smoke.sh` runs it against `vault server -dev`; until that script has been run and passed, treat the API details below as unverified.

### Set it up

1. Create the key in Vault: `vault secrets enable transit` (once), then `vault write -f transit/keys/attenuo-issuer type=ed25519`. Leave it not exportable.
2. Give attenuo a policy that can only read the key and sign with it:

   ```hcl
   path "transit/keys/attenuo-issuer" { capabilities = ["read"] }
   path "transit/sign/attenuo-issuer" { capabilities = ["update"] }
   ```

3. Get attenuo a Vault token with that policy. The simplest secure way is a Vault Agent next to the server (a sidecar in Kubernetes) that logs in with the Kubernetes or AppRole method, renews the token and writes it to a file sink. Set the sink's `mode = 0600` and run the agent as the same user as attenuo (the agent's default mode may let the group read the file, and attenuo refuses a token file that other accounts can read). attenuo reads that file and never writes it. When Vault refuses the token, attenuo reads the file again and tries once more, so the agent can replace the token without a restart. If attenuo talks to the agent's own listener and that listener has `require_request_header`, nothing more is needed: attenuo sends `X-Vault-Request: true` on every request.
4. Find the `kid` of the key's version 1. From a session you trust (your own Vault login, not the attenuo host), read the public key with `vault read -field=keys transit/keys/attenuo-issuer`, which shows each version's public key as standard base64 of 32 bytes, and compute its `kid`:

   ```sh
   B64="<public_key of version 1>"
   (printf '\060\052\060\005\006\003\053\145\160\003\041\000'; printf '%s' "$B64" | base64 -d) \
     | openssl dgst -sha256 -binary | head -c 16 | base64 | tr '+/' '-_' | tr -d '='
   ```

   The escapes are octal, which every `sh` understands (`dash`, the `sh` of Debian and Ubuntu, does not understand `\x` escapes in `printf` and would give a wrong `kid` without an error). Check your tools first with a known answer: with `B64="11qYAYKxCrfVS/7TyWQHOg7hcvPaplMlrwIaaPcHURo="` (the public key of the first test vector of RFC 8032), the line must print `M2Zyxue6fHdQCIasOrhMHQ`. If it prints anything else, do not pin what it prints.

   You can also start the server once with `expected_kids = []`: it refuses to start and names the `kid` of each version Vault lists. That answer comes over the same connection attenuo will use, so check it against the one you computed before you trust it.
5. Configure the server. Remove `private_key_pem_path` (both together refuse to start):

   ```toml
   [issuer.vault]
   address       = "https://vault.internal.example:8200"
   key           = "attenuo-issuer"
   key_version   = 1
   expected_kids = ["<kid of version 1>"]
   token_path    = "/vault/secrets/token"
   ca_pem_path   = "/etc/attenuo/vault-ca.pem"   # the CA of your Vault's certificate
   ```

   `token_env = "VAULT_TOKEN"` works in place of `token_path`, but then a new token takes a restart. The token is never written in the config file. `key_version = "latest"` signs with the newest version Vault lists; use it only with a single server (see rotation below).
6. Start the server. At start it reads the key, holds it to the pins, signs a fixed self-test message twice and checks both signatures, and logs the backend, the key, the signing version and the `kid`. Anything wrong (Vault unreachable, the token refused, the key not `ed25519`, a `kid` not pinned, the self-test failing) stops it with a message that says which.

`address` must be `https://`, or `http://` to a loopback address only, written as an address (`http://127.0.0.1:8100`, `http://[::1]:8100`; a Vault Agent listener on the same host, with its own cache or proxy). `http://localhost` is refused: a name resolves through the host's resolver and is not known to stay on the host. With `ca_pem_path`, only the CAs in that file are trusted for Vault, not the public web PKI roots; set it whenever your Vault uses a private CA, and prefer it even when it does not. Redirects are not followed: point `address` at the active node or at a load balancer in front of the cluster, since a standby node answers with a redirect, which attenuo reports with the address it named.

When Vault refuses the token, the message says to check the token, its policy, the mount and the key name together. Vault answers `403` for any path the token's policy does not cover, which includes a mount or key that does not exist, so the answer alone cannot say which one is wrong.

Do not list `signature` in the Transit mount's `audit_non_hmac_response_keys`. One signature, made once at start, keys the DPoP nonces and the subject digests, and Vault's audit log would then hold it in clear.

### Moving from a key file

1. Create the Vault key as above. It is a new key with a new `kid`; pin it.
2. In the config, remove `private_key_pem_path`, add `[issuer.vault]`, and put the old key's public file in `previous_key_paths`, so live tokens and the audit checkpoints it signed keep verifying. A start with Vault refuses when the log holds checkpoints signed by a key that is not among the verifying keys.
3. Restart, or run `attenuo admin key reload`. The reload's usual checks apply (`keys_reload_drops_current`). With replicas or cached JWKS, publish the Vault key first, as in [rotation with replicas](#rotation-with-replicas-or-cached-jwks): add its public key to `previous_key_paths` on every replica while they still sign with the file, reload them all, and only then switch. Turn the base64 public key into a PEM file with `(printf '\060\052\060\005\006\003\053\145\160\003\041\000'; printf '%s' "$B64" | base64 -d) | openssl pkey -pubin -inform DER -out vault-v1.pub` (octal escapes, as in step 4 of the setup).
4. Destroy the old private key once the overlap has passed, and keep its public file.

The DPoP nonces and subject digests change with the key, as for any key change, and only at a restart.

### Rotating a Vault key

A new version's `kid` is known only once Vault has made it, so a rotation pins it after the fact, and the old version keeps signing until every replica publishes the new one:

1. `vault write -f transit/keys/attenuo-issuer/rotate`. Nothing changes in attenuo yet: `key_version` still names the old version, and the new one is not pinned. A reload now would warn that Vault lists a version whose `kid` is not pinned, and leave it out.
2. Read the new version's public key from a session you trust, compute its `kid` as in step 4 of the setup, and add it to `expected_kids`.
3. `attenuo admin key reload` on every replica. The new version is now published in the JWKS on each; the old one still signs.
4. Wait for every JWKS cache (the cache time of your verifiers).
5. Set `key_version` to the new version and reload every replica. Tokens of either version verify everywhere.
6. To retire an old version, keep its public key in a file first, and only then let Vault forget it. In this order:
   1. Read the old version's public key from a session you trust, write it to a PEM file as in [moving from a key file](#moving-from-a-key-file), add that file to `[issuer] previous_key_paths`, and reload every replica. Its `kid` now verifies from the file, whatever Vault lists.
   2. Wait until every token the old version signed has expired (the longest token lifetime you issue), and for every JWKS cache.
   3. Only then raise the key's `min_decryption_version` above it or trim it in Vault, remove its `kid` from `expected_kids`, and reload every replica. The start and the reload both go through: the audit checkpoints and anchors the old version signed still verify, against the file. In the same edit move the file from `previous_key_paths` to `previous_audit_key_paths`, so that it verifies the audit log only, and keep it there for as long as the log holds a checkpoint or anchor it signed. While its `kid` is in `expected_kids` and Vault lists the version, a file of it in `previous_audit_key_paths` is refused (`key_duplicate`).

   In the other order, the reload refuses while the audit log holds a checkpoint or anchor that version signed (`keys_reload_drops_audit_key`), as for a key file, and a start refuses the same: Vault may stop listing a version as soon as `min_decryption_version` is above it, and a pinned `kid` it no longer lists is not a verifying key. A `key_version` that Vault no longer lists, or that is below the key's `min_encryption_version`, is refused.

Do not set Transit's `auto_rotate_period` on this key. Rotations then happen with no one to pin them, and with `key_version = "latest"` the first reload or restart after one is refused (the new `kid` is not pinned) until someone pins it: a restart in the night can then stop the server. Rotate by hand, as above.

With `key_version = "latest"` and a single server, steps 3 to 5 collapse: once the new `kid` is pinned, the next reload signs with it. Do not use `"latest"` with replicas: a replica that restarts after step 1 and the pin would sign with the new version before the others publish it. With `"latest"` and the new `kid` not pinned, a reload and a start are refused, so a rotation in Vault never changes the signing key without someone pinning it.

A reload connects to Vault again, so it also picks up a new token file, a new CA file, a new address and new timeouts, even when the keys stay the same. A reload that cannot reach or use Vault is refused with `422 keys_signer_failed` and keeps the keys and the connection in force.

### When Vault is down

attenuo fails closed:

- A request that needs a new token (`POST /token`, the IdP intake, `POST /admin/root-token`) answers `503` with code `signer_unavailable` and `Retry-After: 1`. No token is half issued. An exchange refused this way is not recorded as the caller's refusal.
- Tool calls with tokens already issued go on, because verifying needs only the public key, until the audit log holds `checkpoint_every + min(64, checkpoint_every) - 1` entries past its newest checkpoint (1,063 at the default `checkpoint_every` of 1000). Checkpoints are signed after the entries are written, so until then appends do not wait for Vault. At that bound an append waits for Vault at most 2.5 s, then fails, and decisions are refused (`audit_error`) until Vault answers again.
- An operator's defensive action still takes effect: a lease revocation (`POST /admin/leases/{id}/revoke`, `POST /admin/leases/revoke`) that revokes something, a keys reload (`POST /admin/keys/reload`) that changes something, and an operators or agents reload that only takes away (removes operators or agents, lowers a role, brings an `expires_at` forward, and adds, raises or lengthens nothing). That is how a leaked operator token or agent credential is removed during an outage. So does a call of the console's identity provider that switches a person off or deletes them, and a change or a delete of a group that ends a session ([`[admin_ui.scim]`](../reference/config.md#adminuiscim); tools `admin.console.accounts.deactivate`, `admin.console.accounts.delete`, `admin.console.groups.change` and `admin.console.groups.delete`). Their audit records may go past that bound: up to `min(64, checkpoint_every)` more such records are written (the checkpoint slack). They never queue behind other appends waiting for Vault. Nothing else may use the slack, so nothing an agent or an unauthenticated caller does can, and an action that changed nothing (a revocation of a lease already revoked, a reload with nothing new, a block of a person who could not sign in, a change of a group that ends no session) does not use it either. All of them share the one slack, so an identity provider that switches off many people during an outage can spend it. Past the slack such an action still takes effect, but has no audit record: the answer has `"audit_id": null`, the server logs at error level the whole record it would have written (the operator, the leases, the reason), and `admin_actions_unaudited_total{tool}` counts it. Keep your own record of what you did during a long outage.
- Every other record is refused at the bound until Vault answers, but for a few that tenancy needs: the default chain's record of [turning tenancy on](turning-tenancy-on.md), once in the life of a store, and the records of a tenant name's retire and reuse in the tenant's own chain. They are written whatever the bound, since their chain can have no signer then. Both bounds count from the newest checkpoint, whatever made it (a multiple of `checkpoint_every`, the timer, `attenuo audit checkpoint`). So the log never holds `checkpoint_every + 2 x min(64, checkpoint_every)` or more entries past its newest checkpoint: at most 1,127 at the default, and one more for each of those few. Once Vault answers, the server checkpoints the head with no append needed, within about 3 s at worst (the signer tries again every second, and after a failed signature the Vault client lets the next one through only after its 2 s fail-fast window), even when the head is not a multiple of `checkpoint_every`; `audit verify` and the SDK verifiers take checkpoints at any seq. A checkpoint still owed when the server stops is signed at its next start.
- A policy reload, a TLS certificate reload, and an operators or agents reload that adds or widens anything (a new operator or agent, a new token, secret or key, a higher role, a later or dropped `expires_at`), whose audit record cannot be written, is not applied: the answer is `admin_action_not_audited` (503 while the log is at its bound and Vault cannot sign) and what was in force stays in force. Try again once Vault answers. A reload whose client goes away while its record waits on Vault still ends: the record and the change are made together, or neither is.
- A budget refund still takes effect when its record cannot be written (it is made in another store first); the record it would have had is logged and counted as above, without the slack.
- A granted approval whose token was not signed yet is shown without its `approval_token` until the token can be signed. A token already signed is kept in memory and still shown until it expires, the keys are reloaded or the server restarts.

Each request to Vault has `timeout_ms` (default 1000) and is tried up to `max_attempts` times (default 2) when Vault cannot be reached, times out, redirects, or answers `5xx`, `412`, `472` or `473`, with a short jittered pause between attempts. The last three mean that the node cannot serve the request yet ([config](../reference/config.md#issuervault)). A `429` is not tried again. One signature waits at most 2.5 s in all, and the server refuses to start with settings that could wait longer. No checkpoint or prune anchor is signed while the database's write lock is held. (On Postgres, the record of the digests in force that a reload or a takeover writes is signed inside its own transaction, within the same 2.5 s.) Checkpoints are signed by a thread of the audit log after the entries are written, one checkpoint for the last multiple of `checkpoint_every` reached, and stored in a short transaction of their own. A prune signs its "before" checkpoint and its anchor before its transaction, each within 2.5 s, and the appends of the audit log wait for it meanwhile (at most 5 s); a lease revocation's lease change does not. `GET /admin/audit/checkpoint` (`attenuo audit checkpoint`) waits for the signer at most 2.5 s, then answers `503 signer_unavailable`. After a failed signature, every signature of its class fails at once for 2 s, then one request is let through as a probe, so requests that pile up behind an outage do not each wait the full time. The classes are the audit log's signatures (checkpoints and anchors) and all others (tokens, approval tokens), each with its own 2 s and its own probe: when Vault refuses a token signature, checkpoints are still asked for, and the reverse. Requests already waiting on Vault when it goes away are not cut short: each waits its full bound (2.5 s at most) before it fails. A root mint makes two signatures and an exchange one, so plan for that many round trips to Vault on each.

If Vault or its Transit mount has a rate limit quota, set `max_signatures_per_second` below it ([config](../reference/config.md#issuervault)). Without it, a burst of token requests can use up the quota, and Vault then answers `429` to checkpoints too. With it, this server stops asking first: tokens are refused at once (`503` `signer_unavailable`, `Retry-After: 1`) while a fifth of the rate, at least 2 a second, stays free for the audit log. The limit is each server's own, so divide the quota by the number of replicas, and leave room for one burst: up to twice the rate can be sent within one second. With tenancy on (experimental) it is one limit for the server and all its tenants, each with an even part of it: set it to at least a quarter more than the number of tenants, the default one included, and at least two more; a warning says when it is too low, and below that a takeover may leave some tenants without keys until the next tenants reload ([config](../reference/config.md#tenancyvault)). `signer_rate_limited_total{class}` counts what the limit held back, and `signer_requests_total{result="throttled"}` what Vault itself refused with `429`, which means the limit is too high or something else uses the quota. The limit does not share the slots between clients: also set `[limits] token_requests_per_minute`, so that one client, or all of them signing in again after an outage, cannot spend them on requests that end refused.

The audit log's own view of this is `audit_checkpoint_signer_failing` (1 while no checkpoint is signed) and `audit_unsigned_tail` (entries no checkpoint covers yet; near `checkpoint_every` while the signer is healthy, growing toward the bound while it is not). The server logs at error level when the checkpoint signer starts failing, and once more when it recovers, not at every retry.

Watch `signer_requests_total{result}` (alert on anything but `ok`; `bad_signature` means Vault, or the path to it, answered with a signature that is not of the key), `signer_fail_fast_total`, `signer_rate_limited_total` and `signer_request_duration_seconds`. `/readyz` shows `checks.signer_audit` (the audit log's signatures) and `checks.signer_token` (all others) as `ok` or `failing`, and `checks.signer` as `failing` while either is, without marking the server not ready: tokens already issued still verify, and every replica shares the one Vault. Each reflects the last signature of its class this server asked for, not a check made by the probe itself, so it changes only when something of that class is signed: after an outage on a quiet server, `signer_audit` can stay `failing` until the next checkpoint (`attenuo audit checkpoint` signs one), and `signer_token` until the next token. Each replica shows its own view. The server logs it when it changes, not on every probe. Vault's own audit log has one entry per signature, which you can reconcile with attenuo's tokens and checkpoints.

### When the checkpoint signer finds a bad audit row

The server makes two checks before rows are signed. What it finds, and what you do, depends on which one fails.

**A row this process wrote was changed.** The server remembers the hash of the newest rows it wrote itself (the newest multiple of `checkpoint_every` and the head). It compares them with the file in every append, in every attempt of the checkpoint signer, and in both transactions of a prune. If one of them, not yet covered by a checkpoint this process stored, no longer holds that hash, or is gone with no signed prune anchor over it, something wrote to the database file behind the server, however well the change holds together. The signer then latches, for good, in this process:

- The append or prune that found it writes nothing: every record of that append's batch is refused, each with `audit_signer_latched` (a proxied call is denied with `audit_error`). The error log says that an audit row `was changed, or not written by this server, before its checkpoint was signed`, with the seq. `audit_checkpoint_signer_latched` is 1, `audit_checkpoint_signer_failing` is 1, `audit_checkpoint_refused_rows_total` goes up by one, and `/readyz` has `"degraded": true` and `checks.audit_checkpoint_signer` `"latched"`.
- No checkpoint at or past that seq is signed, not even of a later head, and a prune is refused: `GET /admin/audit/checkpoint`, `attenuo audit checkpoint` and the prune routes answer 500 `server_error` with code `audit_signer_latched`. Appends go on until the log reaches its bound of unsigned entries; then every call is refused (`audit_error`, and 500 `audit_signer_latched` on a route). With `checkpoint_every = 0` there is no bound: appends go on, and only checkpoints and prunes stop.
- Nothing in the running server clears this. A restart does, but a restart trusts the file as it is: it does not know what this process wrote, so it would sign over the changed row.

So before you start the server again, treat it as an incident. A clean `attenuo audit verify` does not clear it: a change that holds together, made to entries that no checkpoint covers yet, passes verify, because nothing signed says what those entries were. Instead:

1. Stop the server and keep a copy of the file as it is.
2. Run `attenuo audit verify` to find any row that does not hold together, or does not match its checkpoint.
3. Check that the newest checkpoint in the file is the newest one your `[audit.sink]` received, with the same `head_hash`: a checkpoint added or removed on the host shows there.
4. Compare the entries past that checkpoint, by `seq` and `entry_hash`, with a copy kept off the host: the last good backup of the database, or the records your `[[audit.export]]` SIEM received (each carries its `entry_hash`, unless the sink blinds it with `omit_arguments`). Any seq whose hash differs was changed.
5. Restore the database from the last good backup (see [SQLite file: placement and backup](#sqlite-file-placement-and-backup)), then start the server.

With the Postgres store the same holds for the database in place of the file: stop every node, keep a copy of the database, and restore it from a backup (see [Backup and restore](backup-restore.md#postgres)). A latched node that no longer leads stays latched too, and `/readyz` shows it.

**A row does not hold together.** The entry a checkpoint would sign must decode, its hash must recompute from its record, and it must link to the entry before it. A row that fails this was damaged or edited carelessly, and `attenuo audit verify` reports it on its own:

- The error log says `a checkpoint is owed at an audit row that does not hold together; it is not signed`, with the seq and a fixed text for what is wrong (never the row's content), `audit_checkpoint_signer_failing` is 1, and `audit_checkpoint_refused_rows_total` goes up by one.
- When the bad row is a multiple of `checkpoint_every` below the head, the next attempt signs the head instead, so checkpoints go on and the failing gauge goes back to 0. The bad row stays bad: `attenuo audit verify` reports it, and no checkpoint ever signed it.
- When the bad row is the head itself, every attempt fails (for a tenant's chain that owes no checkpoint at a boundary, only an attempt that was asked for, by the checkpoint timer for one, so there the gauge can go back to 0 between two of them). Appends go on until the log reaches its bound of unsigned entries (the head moves past the bad row, and the signer then signs the new head); if it is already at the bound, every call is refused (`audit_error`) and nothing can move the head.

Either way, a bad row means someone or something wrote to the database file: keep a copy, run `attenuo audit verify`, and compare with what the sink shipped. To get the server going again when the head row is bad, stop it, restore the database from the last good backup, and start it: the start signs what is owed, with no append needed.

### What this does not protect

Whoever controls the attenuo host, or holds its Vault token, can still ask Vault to sign anything while the token works: tokens for any user, approval tokens, checkpoints over a rewritten log. What changes is that this stops when you revoke the token or its policy, and that every such signature is in Vault's audit log. The Vault token, and the DPoP nonce and subject digest secrets, are still on the host. Whoever can rotate, replace, import or restore the Transit key in Vault can make Vault answer with a key of their choosing; with `expected_kids` that key is not trusted until someone pins its `kid`, so check a new `kid` from a session you trust before you pin it, and give write access to `transit/keys/attenuo-issuer` to as few people as you can. Vault also becomes part of what must be up for attenuo to issue tokens.

Of Vault, only the Transit engine with an Ed25519 key is supported. Vault login methods other than a token are not; see the follow-ups in [ADR-0035](../decisions/0035-external-signer.md#not-done-here-follow-ups). Google Cloud KMS is the [next section](#holding-the-signing-key-in-google-cloud-kms), and a hardware module through PKCS#11 the [one after it](#holding-the-signing-key-in-an-hsm).

## Holding the signing key in Google Cloud KMS

With `[issuer.gcp_kms]` the issuer key is an Ed25519 key in Google Cloud KMS, and attenuo asks Google for every signature: each token, the originating-user block, each approval token, each audit checkpoint and each prune anchor ([ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md), [config](../reference/config.md#issuergcp_kms)). The private key never reaches the attenuo host. Tokens and checkpoints look as they do with a key file, so SDKs, verifiers and `attenuo audit verify` need no change.

Before you choose it:

- **The key is in Google's software keystore, not in a hardware security module.** Google has the protection level `SOFTWARE` only for Ed25519. If you need an HSM at Google, this section is not it: that takes keys of another algorithm (ES256), which attenuo cannot sign with yet.
- **Google marks the algorithm `EC_SIGN_ED25519` as not recommended** in its [list of algorithms](https://docs.cloud.google.com/kms/docs/algorithms) (page of 17 December 2026), along with P-256 and others. The reason it gives is that they are not safe against a future quantum computer. That is true of every signature attenuo makes, with any key source.
- **Google signs every token** (`token_signing = "direct"`), so each token costs one or two round trips to Google, counts against the project's quota and is billed.
- **It has never been run against Google.** The tests use a fake written from Google's API reference. `scripts/live-gcp-kms-smoke.sh` checks it against a key of your own; nobody has run that script either. Run it before you rely on this.
- It is for a server without `[tenancy]`.

### Set up the key

The `gcloud` commands follow Google's documentation and have not been run by this project. Run them with your own account, not with the server's.

1. Turn on the Cloud KMS API in the project, and make a key ring and a key. The first version is made with it:

   ```sh
   gcloud services enable cloudkms.googleapis.com
   gcloud kms keyrings create attenuo --location europe-west3
   gcloud kms keys create issuer --keyring attenuo --location europe-west3 \
     --purpose asymmetric-signing --default-algorithm ec-sign-ed25519 --protection-level software
   ```

2. Give the server's service account two permissions, on this key only. A role of your own has just these:

   ```sh
   gcloud iam roles create attenuoSigner --project "$PROJECT" --title "attenuo signer" \
     --permissions cloudkms.cryptoKeyVersions.useToSign,cloudkms.cryptoKeyVersions.viewPublicKey
   gcloud kms keys add-iam-policy-binding issuer --keyring attenuo --location europe-west3 \
     --member "serviceAccount:$SERVICE_ACCOUNT" --role "projects/$PROJECT/roles/attenuoSigner"
   ```

   Google's own roles `roles/cloudkms.signer` and `roles/cloudkms.publicKeyViewer` together do as well. Do not grant a role on the project or the key ring, where it covers other keys too, and give nobody who runs the server the right to change the key.
3. Run the server as that service account: attach it to the Compute Engine host or the Cloud Run service, or use Workload Identity Federation in GKE. On Compute Engine the host's access scopes must include `https://www.googleapis.com/auth/cloudkms` or `https://www.googleapis.com/auth/cloud-platform`. There is no key file to copy: attenuo gets a short-lived access token from the metadata server at `169.254.169.254`. The server must be able to reach that address over HTTP and `cloudkms.googleapis.com` over HTTPS.
4. Find the `kid` of version 1, from a session you trust (your own login, not the attenuo host):

   ```sh
   gcloud kms keys versions get-public-key 1 --key issuer --keyring attenuo \
     --location europe-west3 --output-file issuer-1.pub
   openssl pkey -pubin -in issuer-1.pub -outform DER \
     | openssl dgst -sha256 -binary | head -c 16 | base64 | tr '+/' '-_' | tr -d '='
   ```

   Keep `issuer-1.pub`: you need it when the version is retired. You can also start the server once with `expected_kids = []`; it refuses and names the `kid`s Google answered with. Compare them with yours before you trust them.
5. Configure the server, and remove `private_key_pem_path`:

   ```toml
   [issuer.gcp_kms]
   key = "projects/<project>/locations/europe-west3/keyRings/attenuo/cryptoKeys/issuer"
   key_version = 1
   expected_kids = ["<kid of version 1>"]
   token_signing = "direct"
   max_signatures_per_second = 100
   credentials = "metadata"
   ```

6. Start the server. It reads the key, holds it to the pin, and signs a self-test message twice. Anything wrong stops it with a message that says what. A `403` from Google can mean a missing permission or a key that does not exist: Google does not say which.

To move from a key file, follow [Moving from a key file](#moving-from-a-key-file) with this section in place of `[issuer.vault]` and `issuer-1.pub` as the new key's public file. You can go back the same way, with `issuer-1.pub` in `previous_key_paths`.

In a new GKE pod the metadata server may need some seconds before it answers. attenuo tries three times, within half a second when it is refused at once and within about 7 seconds when nothing answers, and then does not start, so the pod is restarted once or twice. That is harmless.

### Rotating a Google Cloud KMS key

With two nodes on Postgres, "every replica" is each server process, the standby too. A standby cannot reload its keys: put the new config file on it and restart it, before you go on to the next step.

1. Make a new version: `gcloud kms keys versions create --key issuer --keyring attenuo --location europe-west3`. Nothing changes in attenuo: it uses the versions its config names.
2. Compute the new version's `kid` as in step 4 above, and keep its public file. Add the version to `verify_versions` and its `kid` to `expected_kids`, and run `attenuo admin key reload` on every replica. The new version is published and does not sign yet.
3. Wait for every JWKS cache (the cache time of your verifiers).
4. Set `key_version` to the new version, put the old one in `verify_versions`, and reload every replica. Tokens of both versions verify.
5. To retire the old version, **first** put its public file in `[issuer] previous_key_paths`, take the version out of `verify_versions` and its `kid` out of `expected_kids`, and reload every replica. **Only then**, when no node's config names the version any more, disable it at Google, and later destroy it. Once every token of the version has expired, move the file to `previous_audit_key_paths`, and keep it there for as long as the audit log holds a checkpoint or anchor the version signed.

The order of step 5 matters. Google gives the public key of an enabled version only. With a disabled version still in `verify_versions`, the next start is refused, and so is the next reload. After it was destroyed, Google does not give its public key any more at all, and the file is the only copy.

### Quota, cost and Google's log

- **Quota.** By Google's [quota page](https://docs.cloud.google.com/kms/quotas) (21 December 2026) a project may use 6,000,000 tokens a minute for software keys, and a signature takes 100 of them: 60,000 signatures a minute, or 1,000 a second, for everything in the project that uses such keys. Short bursts can be refused below that. Set `max_signatures_per_second` so that all replicas together stay well under what you want to give attenuo. A root token takes two signatures and an exchange one. When Google refuses with `429`, `signer_requests_total{result="throttled"}` counts it, and the signature is not asked for again.
- **Cost.** By [Google's prices](https://cloud.google.com/kms/pricing) (a copy of 26 October 2026) a software key version costs 0.06 US dollars a month and 10,000 signatures 0.03. Look at the page before you plan with that.
- **Log.** Google does not log signatures unless you turn it on: `AsymmetricSign` and `GetPublicKey` are in the *Data Access* audit logs (type `DATA_READ`), which are off by default. Turn them on for Cloud KMS if you want a list of signatures that is not on the attenuo host. With them you can compare the number of signatures with the tokens and checkpoints attenuo made. They can be many, and Google bills for storing them.

### When Google is down

What fails and what goes on is the same as [when Vault is down](#when-vault-is-down). In short, new tokens are refused with `503` `signer_unavailable`, tokens already issued keep working, leases can be revoked, and tool calls stop once the audit log reaches its bound of unsigned entries.

Watch `signer_requests_total{result}` and alert on anything but `ok` and `message_too_large`. The latter counts tokens that Google refused for their size, which their callers can make smaller. But when it rises while `tokens_issued_total` does not, Google's limit is below what your ordinary tokens need, and you cannot use this backend: alert on that. (`ok` rises all the same: the first of a root token's two signatures is over a shorter message.) `/readyz` does not show it. `denied` means that Google refuses the server: a permission was taken away, or the version was disabled. `/readyz` shows `checks.signer`, `checks.signer_audit` and `checks.signer_token` as with Vault, and `checks.signer_credentials` for the access token. `expiring` there is normal for a few minutes of each token's life: the metadata server hands out the same token until shortly before its end. `failing` means that the token has expired and the metadata server gives no other.

### What Google Cloud KMS does not protect

Whoever controls the attenuo host can ask Google to sign anything for as long as the service account may: tokens for any user, approval tokens, checkpoints over a rewritten log. An access token taken from the host works from anywhere until it expires, usually within an hour. To stop it, take the role away from the service account or disable the key version; expect some minutes until a changed role is in force everywhere. So give the service account no other rights, and use it for attenuo only.

Whoever may administer the key can make new versions, but not have them trusted: a version's `kid` must be in `expected_kids`. They can stop attenuo, by disabling or destroying the version. Google itself is trusted with the key.

## Holding the signing key in an HSM

With `[issuer.pkcs11]` the issuer key is an Ed25519 key in a hardware security module (HSM), and attenuo asks the HSM for every signature through the vendor's PKCS#11 module ([ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md), [config](../reference/config.md#issuerpkcs11)). As with Vault, the private key never reaches the host, tokens and checkpoints look exactly as they do with a key file, and every signature is checked against the key's public half before it is used.

Unreleased: no release has this section yet. Know these limits before you choose it:

- **It needs a build of your own.** The release binaries are static and cannot load a library, and neither they nor the image have the feature. Build on Linux with glibc, on the distribution you run on (or an older one): `cargo build --release --locked -p attenuo-server --features pkcs11` (with the Postgres store, `--features pkcs11,postgres`). Any other build refuses the section at start.
- **The module is the vendor's code inside the server.** A PKCS#11 module is a shared library. Once loaded it can read all of the server's memory, and a fault in it can stop the server. Use one only from a vendor you trust with that.
- **It has been run with SoftHSM 2.6.1 only**, which keeps its keys in files and protects nothing. No hardware HSM has been tried. Run `scripts/live-pkcs11-smoke.sh` with yours, and a key made for tests, before you rely on it. AWS CloudHSM does not work: it signs Ed25519 with a mechanism of its own, and `mechanism = "cloudhsm_eddsa"` is refused.
- **The HSM signs every token** (`token_signing = "direct"`), so its speed is the limit on how many tokens a second you can issue: a root token takes two signatures, an exchange one. Keys that the HSM certifies and that sign the tokens in its place are not built yet, nor is a separate key for the audit log.
- **One tenant.** With `[tenancy] enabled = true` the section is refused.

### Set up the HSM

The commands are for SoftHSM and `pkcs11-tool` (OpenSC), which are good for a trial; with an HSM, use the vendor's tools and set the same attributes.

1. Make a token with a label of its own, or choose one, and a user PIN. Then make the key pair in it (leave `--pin` off, so that you are asked for the PIN and it is not in the process list):

   ```sh
   MODULE=/usr/lib/softhsm/libsofthsm2.so
   pkcs11-tool --module "$MODULE" --token-label attenuo --login \
     --keypairgen --key-type EC:edwards25519 --label issuer-2026 --id 01
   ```

   The private key must have `CKA_KEY_TYPE` `CKK_EC_EDWARDS`, `CKA_SIGN` true, `CKA_SENSITIVE` true and `CKA_EXTRACTABLE` false, and `CKA_ALWAYS_AUTHENTICATE` must not be true. Keep the public key object beside it, with the same `CKA_ID`: attenuo reads the public key from there.
2. From a host you trust, read the public key and compute its `kid` and its public file, which you need when you retire the key:

   ```sh
   pkcs11-tool --module "$MODULE" --token-label attenuo --list-objects --type pubkey --id 01
   HEX="<the 64 hex digits of EC_POINT, without a leading 0420>"
   printf '302a300506032b6570032100%s' "$HEX" | tr a-f A-F | basenc -d --base16 > issuer-2026.der
   openssl dgst -sha256 -binary issuer-2026.der | head -c 16 | base64 | tr '+/' '-_' | tr -d '='
   openssl pkey -pubin -inform DER -in issuer-2026.der -out issuer-2026.pub
   ```

   The fourth line prints the `kid`. Check your tools first with a known answer: with `HEX="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"` (the public key of the first test vector of RFC 8032) it must print `BuP9j9opu2CrWVV95h7bCg`.
3. Get the module's digest from a copy you trust (the vendor's package, checked by its signature), not from the file on the server: `sha256sum "$MODULE"`. The file must belong to root (or to the server's account), and only its owner may write it. Name the file itself or a link to it.
4. Write the PIN into a file of the server's account with mode `0600`, holding the PIN alone.
5. Configure the server. Remove `private_key_pem_path` and any other section that holds the key:

   ```toml
   [issuer.pkcs11]
   module_path   = "/usr/lib/softhsm/libsofthsm2.so"
   module_sha256 = "<digest>"
   slot_label    = "attenuo"
   key_label     = "issuer-2026"
   key_id        = "01"
   mechanism     = "eddsa"
   token_signing = "direct"
   pin_path      = "/etc/attenuo/hsm-pin"
   expected_kids = ["<kid>"]
   ```

6. Start the server. It loads the module, logs in, finds the key, holds it to the rules above and to `expected_kids`, signs a self-test message twice and logs the key and its `kid`. Anything wrong stops it with a message that says which. With `expected_kids = []` it refuses and names the `kid` it found; compare that with the one from step 2.

Set `timeout_ms` to at least three times the slowest signature your HSM makes under load. A signature may have to wait for a session first, and one that waited is asked for only while enough time is left for one as slow as the last ones (twice over). Set `max_sessions` to one more than the number of token signatures your HSM is to make at the same time: one session is kept for the audit log. A session that no longer works is closed only when a new one is open, and at most two are replaced at a time, so the HSM may see two sessions more than `max_sessions` for a moment, and those of two signers during a keys reload. Sessions whose thread hangs come on top. When it has no room for one more, the old session is closed first. With `max_sessions = 1` there is none to keep. The audit log still goes first, but it waits for the token signature that is under way, and with a slow HSM a checkpoint can then fail under load. When the HSM limits the length of a message, set `max_message_bytes` to that limit, so that a token that would be too long is refused with a clear error. `max_signatures_per_second` keeps attenuo below a quota you set for it, as with Vault. It does not count the test signatures the server makes by itself, one after a failure and one for each new session (see [below](#when-the-hsm-is-down-or-hangs)), so leave a little room.

**What a session costs.** Opening one takes about 30 calls into the module, and a signature three (counted with SoftHSM). With an HSM in the same machine that is nothing. With one on the network, at 40 ms for each call, a session takes more than a second. So sessions are opened beside the signatures and not inside one: no signature waits for a new session while others work. What a slow session costs shows after a restart of the HSM, when there is no other. The log says how long opening a session took, at the start and each time (`ms`), and warns when that is more than `timeout_ms`. A session that takes more than 5 s is given up, at a start too.

### The PIN

A token locks after a few wrong PINs, and often only its security officer can unlock it. So attenuo tries a PIN the HSM refused once, and not again until `pin_path` holds another one, however often a signature is asked for and through keys reloads. It never tries again after the HSM said that the PIN is locked, and leaves the last try that a token reports to you.
Some answers do not say whether the HSM looked at the PIN: a code of the vendor's own, or a device error. For a PIN that has not worked in this process yet, one such answer counts as a refusal. A PIN that worked before gets more, since the HSM may only be in trouble: at most 3 such logins in a row, with at least 30 seconds between them. After the third it counts as refused, until the file holds another PIN or the server is started again. A login that works sets the count back to none. Another PIN in the file does not: when the first PIN is put back, its pause and its count go on where they were. So when somebody changes the PIN at the HSM and the module reports that in a code of its own, a running server uses up 3 tries, 30 seconds apart, and not one for each signature. It stops sooner when the token reports that one try is left. If your token locks after 3 wrong PINs or fewer and does not report that, stop the server before you change the PIN. An HSM that cannot be reached at all costs no try: the server asks for the token's state and opens a session first, and sends the PIN only when both work. An outage that shows only in the login itself does count.

What this memory cannot cover is a new process: a server that a supervisor starts again and again with a wrong PIN tries it once at each start, until the token reports that one try is left (not every HSM reports that). So set a limit on restarts (`StartLimitBurst` in systemd) and look at the first refusal, not at the tenth. SoftHSM never locks, so it shows none of this.

To change the PIN, change it at the HSM, put the new one in a new file, move that file over the old one and run `attenuo admin key reload`. While the server is logged in it does not use the PIN, so a mistake in the new file shows only at the next login. That comes with a restart of the server, with an HSM that was restarted or lost its sessions, and when the server closes the last session it has, since a token logs the user out then. attenuo keeps that rare: a signature that fails, and a keys reload, open the new session before the old one is closed. It still happens when no session works and a new one does not either: then all are closed, so that the module logs in again (see [below](#when-the-hsm-is-down-or-hangs)). With one session it also happens when the module's answer made no sense, or when the HSM has no room for a second session. A quiet server has two sessions, or one with `max_sessions = 1`; more are opened only when signatures overlap. Try a new PIN with the vendor's tool first. For the same reason a new PIN takes nothing away from a server that is logged in: it signs on with the sessions it has. To take the key away from a server, see [below](#what-an-hsm-does-not-protect).

### Rotating a key in an HSM

An HSM has no versions of a key, so a rotation is a new key. Its `kid` is known before it signs, so every verifier can learn it first:

1. Make the new key pair with another label and another `CKA_ID`, and make its `kid` and public file as in step 2 above.
2. Add the new key's public file to `previous_key_paths` on every replica and reload each. The JWKS now lists the new key; the old one still signs.
3. Wait for every JWKS cache.
4. On every replica, set `key_label` and `key_id` to the new key, put its `kid` in `expected_kids`, replace its file in `previous_key_paths` by the old key's public file, and run `attenuo admin key reload`.
5. When the last token of the old key has expired, delete the old private key in the HSM. Move its public file from `previous_key_paths` to `previous_audit_key_paths` and keep it there for as long as the audit log holds a checkpoint or anchor it signed; a start and a reload refuse without it.

A new version of the vendor's module needs a restart: a process loads one module and keeps it, and a reload with another `module_sha256` is refused. Change the file and the digest together, then restart.

### Moving a key file into an HSM

The clean way is a new key made in the HSM: follow the rotation above, with the key file's public file as the old key. You can also import the key you have, so that its `kid` stays. attenuo then warns at each start that the key was not made in the HSM (`CKA_LOCAL`), since a copy may exist. That is true: the file you import from is one, in every backup too.

A key file that attenuo made holds the public key as well (PKCS#8 version 2), which OpenSSL 3.0 and SoftHSM's tool do not read. Write it without:

```sh
umask 077
{ printf '302E020100300506032B6570' | basenc -d --base16
  sed '/^-/d' issuer.pem | base64 -d | tail -c +13 | head -c 36
} | openssl pkey -inform DER -out issuer-v1.pem
softhsm2-util --import issuer-v1.pem --token attenuo --label issuer-2026 --id 01
```

A key made by `openssl genpkey` needs no such step. Check that the server starts and that the `kid` in its log is the one from before, then destroy both files.

### What is checked of the module, and what is not

attenuo opens `module_path` once, checks the owner, the mode and the digest of the file it opened, and loads that very file, not whatever is at the path by then. Not covered:

- A file whose owner changes it in place after the check. Only root or the server's own account can, which is what the owner and mode check is for.
- The libraries the module itself loads, its configuration files and its environment variables (such as `SOFTHSM2_CONF`). They say which HSM it talks to and can hold secrets of their own, so give them the same owner and mode. What they cannot do is make attenuo trust another key: `expected_kids` decides that.
- The directories above the file. Who can write there can stop the server from starting, by replacing the file, but not make it load another one.

The module is loaded through `/proc/self/fd`, so `/proc` must be mounted, and a module that looks for files next to itself (`$ORIGIN`) does not find them that way; give it their place in its own configuration or in `LD_LIBRARY_PATH`.

### When the HSM is down or hangs

A signature that fails means what it means [with Vault](#when-vault-is-down): token requests answer `503` `signer_unavailable`, calls with tokens already issued go on until the audit log reaches its bound, and the same metrics and `/readyz` checks show it. A session that was closed, or an HSM that was restarted, costs each signature that was under way one attempt, or the first one that comes later. With `max_attempts = 1` there is no next attempt, so that signature fails.

The code a module answers with does not say whether the HSM was restarted. So after a failure that may pass the server makes a test signature on that session, of the message of its own self-test, which is good for nothing else. When it is good, only that one message or moment was bad, and all sessions go on. When it fails, that session is replaced, and at most two more tests tell whether the others are gone too. Meanwhile a signature waits for a session that is known to work, for at most about four fifths of its `timeout_ms`, less when the last signatures were slow, and then takes any there is. The HSM's own log or count shows the tests; attenuo's metrics do not count them.

A message that the HSM refuses for its size is no such failure. The request fails with `signer_message_too_large`, nothing is tested and no other signature waits, however often such a token is asked for. Set `max_message_bytes` all the same when you know the limit. A module that stays in the middle of the operation after such a refusal, against the standard, costs a new session for each, once attenuo has seen it do that.

What a restart of the HSM costs, once it answers again and with the default `max_attempts = 2`:

- When a new session is open well within `timeout_ms`, no signature fails for it, however many sessions there were.
- When that takes longer, signatures fail until the first new session is there. With a session that takes less than 2 s that is one failure for the tokens and one for the audit log, each followed by the 2 s in which others fail at once.
- Some modules go on saying that the user is logged in although the HSM has forgotten it. That ends only when the server has no session left, so it closes all of them and opens one, which logs in. When the module answers `CKR_USER_NOT_LOGGED_IN` or hides the private key, the server does that at once. When it answers with another code, the server does it only after nothing has worked for a second, since closing them all costs a login. With quick sessions the first case costs no signature that has a second attempt, and the second at most one for each class. With sessions slower than `timeout_ms` the first costs one for each class and the second can cost two.

While none works and nobody asks for a signature, the server does not try to open sessions, so an outage costs the HSM nothing. While a signature waits, it tries again 100 ms after each try that failed, or at once with a new PIN. The log has one warning in ten seconds for each kind of failure; `suppressed` in it says how many were left out. When the HSM gives no more sessions and others work, the server goes on with those and asks again 5 s later at the earliest.

An HSM that is slow is not one that hangs. When more is asked for than it signs, signatures wait for a session, the audit log's first. One that has too little time left is not asked for: it fails with "the HSM is behind", and tokens get `503` `signer_unavailable` with `Retry-After: 1`. `signer_rate_limited_total{class}` counts these. An increase of `token` says that the HSM is at its limit. An increase of `audit` says that one signature takes too much of `timeout_ms`, or that `max_sessions` is 1.

A signature that does not verify under the key is never used. One session that gives such signatures is tested and replaced, and the others go on. When no session signs with the key any more, and a new one does not either, the log says `no session with the HSM signs with the issuer's key, a new one included: the key in the token was probably replaced`. Signatures find the sessions out one by one, so with several sessions this line can take a while: with the audit log's signatures alone, about 2 s for each session. Until then each new session that signs wrong is logged as a failure to open one. `signer_requests_total{result="bad_signature"}` rises and `/readyz` shows the signer as failing, as for any wrong signature. Put the key back, and the server signs again without a restart; or, when the new key is meant to sign, list its `kid` in `expected_kids` and [reload the keys](#key-rotation).

A PKCS#11 call cannot be interrupted. When one does not come back within `timeout_ms`, attenuo gives it up and goes on with another thread and another session; the stuck thread is counted in the log until it returns. Opening or closing a session counts as a hang after 5 s, and a test signature after `timeout_ms`. While 8 threads are lost, no new one is started. The calls that are under way by then can hang too, so more than 8 can be lost: at most 7 and the threads that are there at that time. A signer has at most two threads more than `max_sessions`, so that is 13 with the default, and up to 6 more when a keys reload runs meanwhile. After a session hung, tokens leave the last one that works to the audit log until a new one is open. Once none is left, every signature fails at once with a message that says the module hangs. Restart the server then. The sessions of a signer that a keys reload replaced are closed on their threads too. That may take a while and is no hang: these threads count as lost only when none of them has closed its session for `timeout_ms`. Until then they come on top of the numbers above, for each reload in that time. When a login does not come back, no second one is tried, since the first may have been refused.

At shutdown attenuo does not wait for such calls, and it neither logs out nor finalizes the module: the HSM ends the sessions when the process is gone. A module can still hold up the end of the process in its own exit code, or in a call that hangs in a driver. A supervisor that kills the server after its grace period (systemd and Kubernetes do) ends that.

### What an HSM does not protect

Whoever controls the attenuo host can ask the HSM to sign anything while the server's PIN works, and has the PIN. Changing the PIN does not end that: a server that is logged in stays logged in and signs on, and so does whoever controls it. To end it, change the PIN first, so that nobody logs in again with the old one, and then end the sessions at the HSM with the vendor's tool, or stop the server for good. Taking the key from the token, its permission to sign or the user's right to use it also ends it; try with your HSM whether that holds for sessions that are open. Tokens signed meanwhile verify until they expire, or until you [replace the issuer key](backup-restore.md#when-the-server-does-not-end-the-old-access). Most HSMs keep a log of signatures or a count of them; compare it with attenuo's. The HSM's count is a little higher, since attenuo's metrics leave out its test signatures: one after a failure, one for each new session, and up to two more after a restart of the HSM. SoftHSM protects nothing: its keys are files on the host, encrypted with the PIN.

## SQLite file: placement and backup

`[audit] sqlite_path` holds two things in one file: the hash-chained audit log and the lease registry. The server creates the parent directory if it is missing.

Placement:

- Put it on local, durable storage that the service user owns. The server refuses to start when the file's directory is on a network filesystem; see [Not on a network filesystem](#not-on-a-network-filesystem).
- Keep it away from anything agents can reach. Whoever can write the file can rewrite the log and un-revoke leases.
- In a container, mount a volume. The image's working directory is `/var/lib/attenuo`, owned by the `attenuo` user (uid 10001).
- Watch free disk space. An audit append that fails turns the decision into a deny with reason `audit_error`, so a full disk stops all calls and token issuance. That is the fail-closed rule working as designed.
- Rows of the audit log are never deleted unless pruned (`[audit.retention]`), so by default the file grows for as long as the server takes traffic. With `[audit.retention] prune = "manual"` and `[audit.sink]` set, the admin can archive and prune the oldest entries with `attenuo audit prune`; with `prune = "auto"` the server prunes on its own what is older than `keep_seconds` (see [Bounding the audit log](#bounding-the-audit-log)). Without that, size the volume for the log you expect to keep, and never delete rows by hand: a log whose first entries are missing without a valid anchor fails `audit verify`, exactly as a truncated one does. Watch `audit_db_size_bytes` for your own growth rate; how many bytes an entry takes has not been measured.
- The file runs in SQLite's WAL mode, so next to `attenuo.sqlite` you will see `attenuo.sqlite-wal` and `attenuo.sqlite-shm`. They belong to the database: keep them on the same volume, and never copy or delete one of the three on its own. A background thread folds the WAL into the main file every `[audit] wal_checkpoint_seconds` (default 5) and empties it when the server is idle and at a clean shutdown, so after `SIGTERM` the `-wal` file is empty. Under sustained load the `-wal` file grows to roughly 64 to 100 MB before it starts over; leave room for it.

### One process per file

At start-up the server takes an exclusive lock on `<sqlite_path>.lock` (for `/var/lib/attenuo/attenuo.sqlite`, `/var/lib/attenuo/attenuo.sqlite.lock`) and holds it until it exits. A second server pointed at the same file stops before it opens the database:

```text
Error: taking the single-writer fence of /var/lib/attenuo/attenuo.sqlite

Caused by:
    /var/lib/attenuo/attenuo.sqlite.lock is locked by another process: one server process per database file; stop the other instance first (in Kubernetes, use `strategy: Recreate`). The lock file records pid 1234, the last attenuo server that took it; if that process is gone, another program holds the lock (find it with `fuser` or `lsof`).
```

The pid is the one the lock file records, not necessarily the holder: any process that can open the file can lock it without writing to it. The server creates the lock file, the database and SQLite's `-wal` and `-shm` files with mode `0600` (owner only), and the data directory with `0700` when it creates it, so on a shared host other local users can neither read the log nor hold the lock. It narrows a lock file it finds with a wider mode to `0600`. It does not change the mode of a database file that already exists, so a file you made group-readable on purpose (for a backup user) stays that way, and SQLite gives the `-wal` and `-shm` files the same mode. A directory that already exists keeps its mode too: make sure only the server's user can write to it.

The lock is released when the process exits, also on a crash, `kill -9` or OOM kill, so a leftover `.lock` file never blocks a restart; do not delete it by hand. Why it exists: two servers on one file share the lease registry and counters but not the state that makes a credential single use, the run lock that serialises a run's budgeted decisions, or the loaded policy set, so an overlap silently weakens single-use credentials and run limits (see [What v0 is and is not](#what-v0-is-and-is-not)). The CLI is not affected: `attenuo audit verify` and `audit export` read through the admin API or from an export file, never the database itself.

This changes how you roll out a new version. Anything that starts the new instance before the old one has exited now gets a start-up failure instead of a silent overlap:

- **Kubernetes:** one replica, `strategy: type: Recreate`, and a `ReadWriteOnce` volume. The default `RollingUpdate` starts the new pod before the old one is gone, and even with `maxSurge: 0` a new pod can start while the old one is still terminating; the new pod would then fail and restart until the old one has exited. `Recreate` waits until the old pods have terminated before it creates the new one. Expect a short gap in service during a rollout (the old pod drains for up to 10 seconds, then the new one starts); attenuo fails closed, so agents see errors, not unchecked calls.

  ```yaml
  apiVersion: apps/v1
  kind: Deployment
  spec:
    replicas: 1
    strategy:
      type: Recreate
    template:
      spec:
        terminationGracePeriodSeconds: 35
  ```

- **Docker Compose, systemd, a VM pair:** stop the old instance before starting the new one; a failover script must make sure the old host has let go of the volume.

The lock is a `flock` advisory lock. It is reliable on a local disk and on a `ReadWriteOnce` volume mounted by one host. It is not a cluster lock: do not put the file on NFS (SQLite's WAL mode does not work there either, and the server refuses it, below).

Durability (`[audit] durability`):

- `"normal"` (the default) does not `fsync` on each commit. A process crash, `kill -9` or OOM kill loses nothing that was answered. A power failure or kernel crash can lose the most recent decisions, those written since SQLite's last sync, which happens at each WAL checkpoint, normally no more than `[audit] wal_checkpoint_seconds` (default 5) or 256 commits apart. Lower the interval to narrow that window. The log that remains is a clean prefix: no torn entry, no corruption, and `audit verify` passes with an earlier head. Lease revocations are always synced, so a revoked lease stays revoked.
- `"full"` syncs every commit, so an answered decision is on disk. Use it when your record-keeping rules say the audit trail must survive power loss. It costs throughput, mostly for a single client (each commit waits for its `fsync`; under concurrency group commit lets one `fsync` cover a batch): on the development container one client went from about 1,000 calls per second at `normal` to between about 450 and 830 at `full`, and 32 clients from about 4,500 to between 2,200 and 5,700, depending on what else the host was doing (see [performance](../design/performance.md)). On storage with slow syncs (network block devices, some cloud disks) the gap is larger.
- Either way, ship signed checkpoints off the host (below). After a power failure they are what tells you how much of the tail was lost.

Backup:

- [Backup and restore](backup-restore.md) has the whole procedure. In short: while the server runs, use `attenuo audit backup --db /var/lib/attenuo/attenuo.sqlite --out /backups/attenuo-$(date +%F).sqlite` (not in 0.2.1; added after it), which copies the file with SQLite's online backup API and checks the copy. With 0.2.1, stop the server and copy the file, or use `sqlite3 ... ".backup ..."` (the same API without the checks; not tested here). Never a plain file copy of a running server's files.
- Keep the PEM and the config separately from the database backup.
- Know what a restore does. Restoring an old backup rewinds the lease registry, so a lease revoked after the backup is live again in the file, and it cuts the audit log back to that point. The first server started on a copy that `attenuo audit backup` made therefore revokes every lease in it, and agents log in again. For any other copy, and for one on which somebody ran `--keep-access`, run `attenuo audit restore-mark --db <file> --end-access` first ([the mark of a backup](backup-restore.md#the-mark-of-a-backup), not in any release yet). Run-limit counters, run labels, approvals and single-use credential markers roll back too. See [what a restore of an older backup means](backup-restore.md#what-a-restore-of-an-older-backup-means) and what to do about it.
- Copy `GET /admin/audit/checkpoint` (`{seq, head_hash, at, kid, signature}`) somewhere the server's host cannot write, such as a ticket system or a separate log store. A hash chain proves the log was not edited in the middle. It does not prove nobody truncated the end or rebuilt the chain. The server signs a checkpoint every `[audit] checkpoint_every` entries and every `checkpoint_interval_seconds`, and `audit verify` rejects a log that is shorter than a stored checkpoint or whose hash at that `seq` differs. The signing key is the server's own, so a checkpoint stored only on the host will not help if the server process is compromised. Set `[audit.sink]` (webhook, a file on another mount, or S3) so each checkpoint leaves the host when it is signed, with credentials that can add but not overwrite; then `attenuo audit verify --file export.jsonl --jwks audit-keys.json --checkpoints shipped.jsonl` (the saved [keys of the audit log](../reference/http-api.md#keys-of-the-audit-log)) shows any checkpoint signed again after it was shipped. Alert on `audit_sink_dropped_total` and on `readyz` reporting `"degraded": true`.
- Keep retired signing keys in `[issuer] previous_audit_key_paths` for as long as you want old checkpoints to verify. Without the old key among the [keys of the audit log](../reference/http-api.md#keys-of-the-audit-log), a checkpoint it signed is reported invalid.

### When another process writes to the audit log

The lock keeps a second server from starting on the same file, but it is advisory: a process that does not take it can still write (a tool such as `sqlite3`, or a second server on a filesystem whose locks do not work). So the server also checks the log itself ([ADR-0038](../decisions/0038-single-writer-latch.md)). It remembers the head of the audit log it wrote last. Every write it makes to the log (an append, a checkpoint signer pass, a prune, each step of a prune's deletion) checks, in the transaction that writes, that the head is still that one. Two writes on the same connection touch no log row and are not checked: the export cursors and marking an anchor shipped. If another process appended a record or made a prune, the head has moved forward. If rows were deleted, or an older copy of the file was put back under the running server, the head has moved back. If the head row was replaced, its hash differs. In each case the server latches:

- The write that found it writes nothing, and so does every later one. Every decision that needs an audit record is denied with `audit_error`, and a route that writes one answers 500 `server_error` with code `audit_single_writer_latched`. No checkpoint is signed and no prune runs. What the denied decision charged is refunded and an approval it took is given back: its record is certainly not in the log.
- The other process's records are left as they are. The server never writes over them, deletes them, or chains a record of its own onto them.
- `/readyz` answers 503 with `checks.audit_single_writer` `"latched"`, so a load balancer stops sending traffic. `audit_single_writer_latched` is 1. The error log says `the audit log's head is not the one this server wrote last`, with both seqs, once.
- The server writes a marker into the database file (an `audit_meta` row named `single_writer_latch`, with both seqs and hashes). It touches no audit row. If the other writer holds the file's write lock at that moment, the server tries again, with a growing pause up to 5 seconds, until the marker is written; meanwhile `audit_single_writer_marker_unwritten` is 1 and each failed try is logged at error level (at most once a minute). A later latch keeps the first marker.
- A restart does not clear the latch: a server that starts on a file with the marker starts latched, with `/readyz` 503 and the gauge at 1 from the start, signs and prunes nothing, and logs once how to acknowledge it. The server reads the marker only when it starts.
- A latched server still sends the records already in the log to its `[[audit.export]]` sinks and still ships prune anchors to `[audit.sink]`. Neither writes to the log.
- If the server stops before the marker is written (a crash or a kill in the moment after the latch), there is no marker, and the next start trusts the file as it is. This cannot be detected from the file. If the error log shows the latch, follow the steps below whether or not the next server starts latched.
- The marker guards against a second writer by mistake, not against someone who controls the file. Anyone who can write the file can delete the marker (the next start is then clean, with no trace) or plant one (the next start is then latched). That is the same trust as changing the audit rows: keep the file and its directory the server user's alone.

The server notices only when it writes. An idle server with no checkpoint owed notices at its next write, not before.

A record that this server wrote but could not confirm (a commit whose outcome is unknown, see `audit_outcome_unknown`) is its own and does not latch: the server knows the hash of its last entry and accepts the head when it finds it there.

What to do. Do not start the latched server to look at the log: it stays latched, and nothing is gained.

1. Stop every server and tool that uses the database file. Find the other writer: a second instance started by a deploy, a failover script, a cron job, someone with `sqlite3`.
2. Copy the file (with its `-wal` file, or with `attenuo audit backup` while nothing writes) and keep the copy as evidence.
3. Run `attenuo audit single-writer --db <file>` on the stopped server's file. It prints where the server had left the head (`server's head`), where it found it (`found instead`), the head now, and the rows after the server's head (up to 100). Those rows are the other writer's, and anything after them.
4. Verify the copy, not the live file: start a separate server on the copy (another directory, loopback only, not in rotation) and run `attenuo audit verify` and `attenuo audit export --from <server's head + 1>` against it. Remove `[audit.sink]` and every `[[audit.export]]` from the config of that server first: a copy taken without the marker starts clean, its first signer pass signs the other writer's rows, and it would ship that checkpoint and those records as if they were the real log's. Then stop it and throw the copy's directory away. The log is one chain, so verify should pass; the export shows what the other writer's records are.
5. Decide whether to keep them. They were not checked against this server's run limits or single-use markers. If you do not trust them, restore the database from the last good backup (see [Backup and restore](backup-restore.md)); a backup taken before the latch has no marker (one taken after it has the marker, and restores latched). If the latch closed because the head moved back (`the row at seq N no longer has the server's hash`), find out who restored or changed the file before you go on.
6. Acknowledge, with every server still stopped: `attenuo audit single-writer --db <file> --acknowledge-head-seq <seq>`, with the head seq now that the command printed (the other writer may have gone on after the marker, so this can be past `found instead`). Any other seq is refused and changes nothing. The command refuses while a server holds the file. It replaces the marker with an acknowledgement row (the marker, the head seq and hash, the time) and touches no audit row. If the command says the marker is unreadable (the row is not a marker, for example a planted one), it is removed only when you add `--acknowledge-unreadable`.
7. Start one server and put it back in rotation. Its first write is an audit record of the acknowledgement (tool `admin.audit.single_writer.acknowledge`, with the expected, found and acknowledged seqs and hashes), so the log itself says that you accepted the other writer's rows. It then goes on from the head of the log as it is, and its checkpoints sign the other writer's rows with this server's key. Only acknowledge rows you are willing to vouch for.

### Not on a network filesystem

Before it takes the lock, the server asks the operating system which filesystem holds the database's directory (`statfs`, after symbolic links are resolved) and refuses to start on a network filesystem:

```text
Error: checking the filesystem of /mnt/nfs/attenuo/attenuo.sqlite

Caused by:
    /mnt/nfs/attenuo is on a network filesystem (nfs): SQLite in WAL mode needs every process on one host, and file locks there may not keep a second writer out, so the audit log and lease registry could be corrupted. Put sqlite_path on a local disk or a volume one host mounts (a ReadWriteOnce volume), or set `[audit] allow_network_filesystem = true` if only one host ever mounts this filesystem and its locking works.
```

SQLite in WAL mode keeps its index in shared memory, which only works when every process is on one host, and on a network filesystem file locks (the single-writer lock included) may not keep a second writer out. What goes wrong is not an error but two writers that both think they hold the lock, and a corrupt log ([multi-replica design](../design/multi-replica.md), section 3 (d)).

- **Refused.** On Linux: NFS, SMB/CIFS (SMB 1 to 3), NCP, Coda, AFS, 9p (also WSL 2's `/mnt/c` and VM shared folders), CephFS and Lustre. On macOS: `nfs`, `smbfs`, `afpfs`, `webdav`, `cifs`.
- **Warned, not refused: FUSE.** The kernel reports one type for every FUSE filesystem, remote (sshfs, s3fs, GlusterFS, ceph-fuse) or local (fuse-overlayfs, the root filesystem of rootless containers; gocryptfs). The server starts and logs `the database is on a FUSE filesystem`. If yours is remote, move the file.
- **Not checked.** When `statfs` fails, or on a platform other than Linux, Android, macOS and iOS, the server logs that it could not tell and starts. Cluster filesystems on shared block storage (GFS2, OCFS2) are not detected.
- **Override.** `[audit] allow_network_filesystem = true` starts the server anyway and logs a warning at every start. Use it only when one host ever mounts the filesystem and you know its locking works; it does not make two servers on one file safe. Not tested against a real NFS or SMB mount: the detection is covered by tests of the type numbers and names, not by a mount.

## Bounding the audit log

By default no row of the audit log is ever deleted. To keep the file bounded, prune the oldest entries now and then, after archiving them ([ADR-0015](../decisions/0015-audit-retention.md), [design](../design/audit-retention.md)).

1. **Enable it.** Set `[audit.retention] prune = "manual"` ([config](../reference/config.md#auditretention)). It needs `[audit.sink]`, so the checkpoints and the prune's signed anchor are shipped off the host. `min_age_seconds` (90 days by default) is the youngest entry a prune may remove. Restart the server.
2. **Plan.** `attenuo audit prune --before 2026-08-01T00:00:00Z --dry-run` prints the boundary the server would use (the newest checkpoint older than that time that no live run points into and that the sink has delivered), how many entries it removes, and which guard limited it. It changes nothing.
3. **Prune.** `attenuo audit prune --before 2026-08-01T00:00:00Z --archive /mnt/archive/attenuo-0001.jsonl` exports the entries to the archive (mode 0600 on Unix), verifies it with the keys of the audit log (pass `--jwks <file>` to use keys you hold yourself rather than the server's), and only then asks the server to prune, with the archive's SHA-256 signed into the anchor. Nothing on the server changes before that last request, so a failure or crash before it leaves the log as it was. If the request itself fails, the archive is kept, and `attenuo audit prune --archive /mnt/archive/attenuo-0001.jsonl --reuse-archive` sends it again. The rows are then deleted in the background, in batches of `batch_rows`; reads start after the boundary at once.
4. **Keep the archive off the host.** After the prune, the archive is the only copy of those entries. Copy it to storage that whoever holds this host cannot change (an Object Lock bucket, a separate machine), and keep every archive: the next prune's archive starts where this one ends. `attenuo audit verify --file attenuo-0001.jsonl --file attenuo-0002.jsonl --file retained.jsonl --checkpoints shipped.jsonl` checks them, with an export taken now, as one log, and prints `from genesis` when the first file starts at seq 1. Each pair must link by hash; the later file's header anchor, if present, must name the earlier file's end. Use the keys you saved yourself (`--jwks`, the saved `/.well-known/attenuo-audit-keys.json`): keys fetched from the server only show that the files are consistent with what the server publishes now.
5. **The file does not shrink by itself.** SQLite keeps the freed pages and reuses them for new entries, so after a prune the file stays the same size and stops growing until the freed space is used up. `audit_db_free_bytes` shows how much is free. The server never shrinks the file. To give the space back to the disk, compact it offline:
   1. Stop the server.
   2. Back up the file: copy `attenuo.sqlite` and its `-wal` and `-shm` files, if there are any, while nothing runs.
   3. Run `attenuo audit compact --db /var/lib/attenuo/attenuo.sqlite --dry-run`. It runs the checks and prints how much would be freed and how much free space it needs. Then run it again without `--dry-run`. Use the same attenuo version as the server.
   4. Start the server, and run `attenuo audit verify`.

   [`audit compact`](../reference/cli.md#audit-compact---db-path) runs SQLite's `VACUUM` on the file and then empties the WAL, so the file gets smaller. It refuses (exit 2) when the file is in use, when it is not in WAL mode, when `PRAGMA integrity_check` is not `ok`, when the schema version is not the one this attenuo reads, when the hash chain does not verify, or when there is not enough free space. After `VACUUM` it checks that the schema version, the entry count, the chain head, the prune marker, the newest anchor and every row of every table are what they were. If anything differs, or a step after `VACUUM` fails so the file cannot be checked, it exits 3: do not start the server on that file, restore the backup. A refusal or a dry run leaves the database and its WAL byte for byte as they were; it may create `attenuo.sqlite.lock` and write its pid there, as the server does. It writes no audit entry, since it changes no row.

   Free space: `VACUUM` writes a copy of the live data (the file less its free pages) into SQLite's temporary directory (`SQLITE_TMPDIR`, else `TMPDIR`, else `/var/tmp`, `/usr/tmp` or `/tmp`) and once more into the WAL next to the file. The command asks for that much on each filesystem, plus 2% and 16 MiB, and twice that when both are on one filesystem.

   "In use" means one of two locks. The server holds `attenuo.sqlite.lock` for as long as it runs, busy or idle. SQLite's own lock covers other programs: in WAL mode, which the server always leaves the file in, a connection that has read the file holds a shared lock until it closes, so a `sqlite3` shell or a backup tool with the file open is seen too. Not seen: a connection that was opened but has not read anything yet, and one opened with SQLite's `nolock=1` or `immutable=1`, which take no locks. The command always refuses a file on a network filesystem, where neither lock can be trusted, even when the server's config sets `allow_network_filesystem = true`. When it cannot tell the filesystem type, it goes ahead, as the server does.

Never delete rows by hand: a log whose first entries are gone without a valid anchor fails `audit verify` at its first entry, as a truncated log does.

### Pruning on a timer

To have the server prune for you, set:

```toml
[audit.retention]
prune = "auto"
keep_seconds = 7776000                       # prune what is older than 90 days
interval_seconds = 3600                      # look once an hour (the default)
archive_dir = "/var/lib/attenuo/audit-archive"  # keep a copy of what is pruned
```

`keep_seconds` must be at least `min_age_seconds` and at least a day. Every interval the server makes the same plan as step 2 with `keep_seconds` as the age, verifies the entries it would prune, and prunes them only if they verify and the sink has delivered their checkpoint and the last anchor. You can still run `attenuo audit prune` by hand; the two never both commit.

**Set `archive_dir`.** We recommend it for every server with `prune = "auto"`. Create the directory first, writable by the server's account only (the server warns if its group or everyone can write it), and give an absolute path (a relative one is taken from the server's working directory). The server refuses to start if it cannot write there. Before each prune, the server writes the entries it is about to remove into it as `audit-<from>-<through>.jsonl`, the same file `attenuo audit export` writes, and checks the file. If that fails, nothing is pruned. The anchor it ships carries the file's SHA-256.

The server does not move these files. That is your job, as in step 4:

- Copy new files from `archive_dir` off the host (to backup storage, object storage, another machine). Someone who controls the host can delete the files there. The SHA-256 in the shipped anchor is what proves that a copy you kept is the real one: check it with `sha256sum`, or with `attenuo audit verify --file <archive> ... --file <retained> --checkpoints <shipped>`, which checks the files against the shipped anchors.
- Delete old files from `archive_dir` when your own policy allows. The server never replaces a file and never deletes one it did not just write (it removes its own file only when the prune that file was for did not happen). A file with the name it wants that is not that prefix's archive stops the automatic prune (`reason="archive_exists"`) until you move it away. The shipped anchors name the real archives; a file that matches no anchor is not part of the log, and the server warns about it once.
- Plan for the space: each file holds the entries one prune removed. `max_entries_per_run` (a million by default) caps that size, and also splits the first prune of a large old log into several runs.

**Without `archive_dir` the server keeps no copy.** It warns at start. The shipped checkpoints and anchors prove how many entries were pruned and their last hash, not what they said. If you must keep the records and do not set `archive_dir`, export each new stretch yourself, from the seq after your last archive to a recent checkpoint, well before it passes `keep_seconds`, and keep those files off the host. Entries that pass `keep_seconds` before you export them are gone for good.

**The clock matters.** The cutoff of a run is `keep_seconds` before the earliest of three times: now, the newest entry that is not a prune record, and the wall time at start plus the monotonic time since. Inside one process, a clock jump cannot speed pruning up: the cutoff moves at most as fast as the monotonic clock, with or without new entries. Across a restart the server cannot tell a jumped clock from real downtime, so after a restart with a wrong clock the cutoff starts from the wrong time. Entries written while the clock was behind carry old timestamps, and once the clock is set right they can be pruned early by up to that error. On an idle server the last `keep_seconds` before the newest entry are kept. `archive_dir` is what protects the content. Keep NTP healthy, alert on `clock_jump`, and set `archive_dir`.

Watch it with these:

- `audit_auto_prune_runs_total{outcome="failed"}` should stay at 0. `reason="verify_failed"` means the entries do not verify: the server keeps them, and `attenuo audit verify` tells you where the log is broken. Treat it as an incident. `reason="archive_write_failed"` means `archive_dir` is missing, read-only or full. `reason="archive_exists"` means a file with the archive's name that is not this prefix's archive is in the way.
- `audit_auto_prune_runs_total{outcome="skipped",reason="clock_jump"}` should stay at 0. An increase means the wall clock and the monotonic clock moved apart by more than an hour between two runs. Most often the host's clock was stepped; check it. On Linux the monotonic clock does not count a suspend or a VM pause, so resuming a paused host or VM can count one too.
- `audit_auto_prune_runs_total{outcome="skipped",reason="sink_behind"}` growing means the sink is not delivering; nothing is pruned until it does.
- `audit_prune_last_timestamp_seconds` tells you when the log was last pruned, by anyone.
- `GET /admin/audit/prune/plan` shows the settings and the last run under `auto`, and so does `attenuo audit prune --dry-run --through <seq>`.

A run that fails is logged and tried again at the next interval. It never stops the server and does not change `/readyz`. At shutdown the server waits for a run in progress to finish. A run reads every entry it removes, to verify it and, with `archive_dir`, to write and check the file, so the first runs on a large log that was never pruned can take a while; `max_entries_per_run` keeps each one bounded. The deletes then take several runs of the maintenance task.

## Leases: tuning the interval

Every hop's token is bound to a lease. A call is refused if any lease in the chain is revoked, unknown or expired. A holder keeps its lease alive with `POST /token/renew`. The setting is:

```toml
[issuer]
default_ttl_seconds    = 900   # token lifetime
lease_interval_seconds = 300   # how long a lease lives after issue or renewal
```

What the interval controls:

- **An explicit revoke** is immediate, at any interval. It does not wait for expiry.
- **An agent that dies or stops renewing** keeps working until its lease runs out, at most one interval, and never past the token's `exp`.

Shorter is safer and busier. Agents should renew at about a third of the interval, so a 300 second interval means a renewal every 100 seconds per live hop. Each renewal is one row in the audit log. At 60 seconds, a hop renews every 20 seconds, which is 180 rows an hour per hop just for renewals. Longer is quieter and leaves a crashed agent's access open longer.

Tokens still end at `default_ttl_seconds` whatever the lease says, and an exchange can ask for less. Start with the defaults. Move the interval down for high-risk tools, and measure the renewal traffic before you do.

If the lease interval is longer than the token lifetime, the lease is capped by the token, so the interval has no extra effect.

## Revoking during an incident

Revoke from what you know. All of these need the admin token, take effect on the next request, and write an `admin.lease.revoke` audit record:

- A lease id (from a denial's audit record, or the console): `attenuo lease revoke <id>`, everything delegated from it goes too.
- A run (the `chain_id` of its audit records): `attenuo lease revoke --chain-id <id>`, the whole delegation chain.
- A user (the `sub` your IdP issued, as in the audit records' `originating_subject`): `attenuo lease revoke --user <sub>`, every run of that user.
- An MCP session (the `Mcp-Session-Id` from a client's or upstream's logs): `attenuo lease revoke --session <id>`, the run that opened that session through the proxy. The server keeps only a hash of the id; the output shows the session's audit tag and the resolved `chain_id`.

Run the selector forms with `--preview` first: it lists the leases that would be revoked and changes nothing. The admin console does the same from a lease page: "Revoke chain…", "Revoke by session…" (you paste the session id; the console shows only its tag) and, when the lease has a recorded user, "Revoke all for <user>…" show the preview, then revoke after you give a reason and type a confirmation, and link to the audit record. The console listener needs `[admin_ui] allow_write = true` for the revocation itself. A user is matched by subject under every trusted issuer. Leases issued before the server recorded subjects are not matched by `--user`; if you upgraded during a user's run, revoke that run by `--chain-id` as well. To stop a user getting new tokens as well, disable them at the IdP: a revocation covers the leases that exist, not the next root token.

Once customer-held encryption keys can be turned on: a revocation by lease, chain or session works without the key service, and one by `--user` does not. When `--user` fails for a key, the answer says whether some leases may have been revoked; send the same call again once the key service answers, and revoke by `--chain-id` meanwhile.

From code, the SDKs' admin clients send the same request: Python `admin.revoke_by_selector(chain_id=run, preview=True)`, then without `preview`; TypeScript `admin.revokeBySelector({ chainId: run }, { preview: true })`. `user=` / `{ user }` and `session=` / `{ session }` work the same way.

## Logging

The server logs through `tracing` to standard output. Control it with `RUST_LOG`.

| Level | What you get |
| --- | --- |
| `info` (default) | Startup, config path, issuer public key, policy ids, one line per authorization decision, token issuance, lease revocations |
| `warn` | Also shown at `info`: the dev root mint is on, the audit log is in memory, the key is ephemeral, rejected requests |
| `debug` | Per-request detail, for diagnosing a client. Noisy. Do not leave it on |

Examples: `RUST_LOG=info`, `RUST_LOG=attenuo_server=debug,info`.

**Format.** Text lines by default. For a log shipper (Loki, Elasticsearch, CloudWatch, a Kubernetes log pipeline), set `ATTENUO_LOG_FORMAT=json` or `[logging] format = "json"`; the variable wins over the file. Each line is then one JSON object:

```json
{"timestamp":"2026-11-12T19:14:20.540106Z","level":"INFO","message":"decision","decision":"Allow","reason":"\"policy_allow\"","subject":"\"alice@example.com\"","agent":"\"coder\"","server":"\"github\"","tool":"\"read_file\"","seq":4,"target":"attenuo_server::authz::pipeline","span":{"agent":"\"coder\"","chain_depth":2,"server":"\"github\"","session":"","subject":"\"alice@example.com\"","name":"mcp_request"},"spans":[{"...":"..."}]}
```

`timestamp`, `level`, `target` and `message` are always there; the event's own fields sit next to them, and `span` and `spans` carry the request context the text format prints before the message. Strings that come from a caller (subject, agent, server, tool, reason) are written in their escaped, quoted form, as in the text format, so a newline or a quote in them cannot forge a line or a field (SR-18); strip the outer quotes in the shipper if you want the bare value. An unknown format refuses to start.

**Colour.** ANSI colour codes are written only in the text format and only when standard output is a terminal, so a container, a systemd unit or a redirect to a file gets plain text. `NO_COLOR=1` switches them off on a terminal too.

**Personal data.** Log lines name the agent, the chain depth, the tool, the decision and, by default, the user subject (the decision and rejection lines, token issuance, approval decisions, and every line inside a proxied request's `mcp_request` span). A subject is usually personal data, such as an email address. If your logs go somewhere with wider access or a longer retention than the audit log, set `[logging] redact_subjects = true`: subjects are then written as `hmac:` and 16 hex digits, the same keyed digest trace export uses for `attenuo.subject_digest` ([observability](observability.md)), so you can still group lines by user and match them to traces, and find the user in the audit log, which always keeps the subject. The digest changes when the issuer key does. Agent ids, the actor token's subject on an exchange (a workload identity) and tool names are not redacted.

Log lines are an operational aid and are not the audit record. The audit log is the record. Do not rely on stdout for forensics.

## Docker and Compose

The repository has a `Dockerfile` with two targets and a `docker-compose.yml` that runs the leak demo. The compose file is a demo, not a production layout. `scripts/compose-smoke.sh` builds both targets, starts the compose demo, waits for the health check and plays the demo's scenario; CI runs it (the `compose` job). The release workflow's multi-arch build and push have not run yet.

The release image (target `runtime`, the default):

- holds `attenuo-server` and the `attenuo` CLI, nothing else from this repository, on `debian:bookworm-slim` with no extra packages (no `curl`; TLS uses rustls with its built-in roots, not the system store);
- runs as uid 10001 (`attenuo`), working directory `/var/lib/attenuo` (mode 0700);
- expects a config at `/etc/attenuo/config.toml` (the default `CMD` is `--config /etc/attenuo/config.toml`);
- exposes 8080 and has a `HEALTHCHECK` that runs `attenuo --server http://127.0.0.1:8080 health`, which asks `GET /healthz` and exits 0 or 1 ([CLI reference](../reference/cli.md#health)). If your `[server] listen` uses another port, override the health check with that port.

The demo image (target `demo`) adds the fake MCP server the demo uses as its GitHub upstream. Never deploy it.

```sh
docker build -t attenuo:dev .                  # release image
docker build --target demo -t attenuo:demo .   # demo image
```

For anything beyond the demo, start from the demo's compose file and change these things:

```yaml
services:
  attenuo:
    image: attenuo:dev
    command: ["--config", "/etc/attenuo/config.toml"]
    ports:
      - "127.0.0.1:8080:8080"        # reverse proxy on the host or in another container
      # [admin] listen (9102 here) is not published; operators reach it from the host's
      # loopback only if you add "127.0.0.1:9102:9102", or with docker compose exec.
    volumes:
      - ./attenuo.toml:/etc/attenuo/config.toml:ro
      - ./policy.cedar:/etc/attenuo/policy.cedar:ro
      - ./issuer.pem:/etc/attenuo/issuer.pem:ro
      - attenuo-data:/var/lib/attenuo
    stop_grace_period: 35s         # above the server's worst case at shutdown, see Signals
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true

volumes:
  attenuo-data:
```

Keys that differ between deployments of the same file can come from the environment instead, as `ATTENUO__<SECTION>__<KEY>` ([environment overrides](../reference/config.md#environment-overrides)). The container-specific addresses are the usual ones:

```yaml
services:
  attenuo:
    environment:
      ATTENUO__SERVER__LISTEN: "0.0.0.0:8080"        # inside the container only
      ATTENUO__ADMIN__LISTEN: "0.0.0.0:9102"         # not published
      ATTENUO__SERVER__PUBLIC_URL: "https://attenuo.example.com"
      ATTENUO_ADMIN_TOKEN: ${ATTENUO_ADMIN_TOKEN:?set ATTENUO_ADMIN_TOKEN}
```

The server applies them before its startup checks, logs the names of the keys they set (never the values), and refuses to start on a variable it cannot apply: a misspelt name, a value of the wrong type, an empty value, a list or `[[...]]` entry, or any `[dev]` key. The same file can then run on a workstation with its loopback defaults. A plain `docker run` takes them as `-e ATTENUO__SERVER__LISTEN=0.0.0.0:8080`.

Matching settings in `attenuo.toml`: `policies_path = "/etc/attenuo/policy.cedar"`, `private_key_pem_path = "/etc/attenuo/issuer.pem"`, `sqlite_path = "/var/lib/attenuo/attenuo.sqlite"`, `listen = "0.0.0.0:8080"` (inside the container only; the published port stays on loopback), `public_url` set to the URL clients use, which a non-loopback `listen` requires, and `[admin] listen` on a port of its own (the server refuses to start with the admin API on a non-loopback main listener otherwise). The demo's `examples/github-leak-demo/config.docker.toml` binds `[admin] listen = "0.0.0.0:9102"` and does not publish it. The server then logs the start-up warning `[admin] listener is not on loopback: restrict it with network policy to the hosts operators use`, which is expected here: inside a container, `0.0.0.0` is what lets a port mapping or another container reach the listener at all, and while 9102 is not published only containers on the compose network can reach it. This production layout itself (volume, key file, restart policy) has not been run; the demo's compose file, which shares the image, ports, health check and hardening options, is what `scripts/compose-smoke.sh` tests.

Notes:

- **Signals.** The server shuts down gracefully on SIGTERM (what `docker stop` and Kubernetes send) and on SIGINT. It stops accepting connections, gives in-flight requests up to 10 seconds to finish (on the admin API, admin console and metrics listeners too), stops its timers, closes the database and releases its lock, then exits; it logs `shutdown signal received; draining`, `shutdown complete` and `single-writer fence released`. With `[audit.sink]`, `[approvals.notify]` or `[leases.notify]` set, the server then gives what they still have queued 5 more seconds, shared by all three, and a request already in flight can run to its own `timeout_seconds`. With `[telemetry]` set, spans get up to 5 seconds after that. So the worst case is 10 + 5 + the longest `timeout_seconds` + 5 + 2 seconds, which is 32 seconds with the default timeouts. Set `stop_grace_period` (or `terminationGracePeriodSeconds`) above that; the examples and the Helm chart use 35 seconds. A grace above 10 seconds but shorter than the worst case only cuts this tail: approval and revocation notices still queued stay in the outbox and are sent at the next start. No `stop_signal` override is needed. SQLite writes are transactional, so even a kill does not corrupt the log.
- **Read-only root.** The server only writes under the data directory and, when the key file is missing, to the key path. Keep the key file in the read-only mount, so a missing key is an error you see, not a new key you did not plan.
- **Upstreams** must be reachable from the container. `127.0.0.1` in `[[upstreams]]` means the container itself. The proxy gives an upstream `[proxy] upstream_connect_timeout_seconds` (default 5) to accept a connection and `upstream_response_timeout_seconds` (default 120) to send response headers, or a JSON answer it must read; past that the agent gets `502 upstream_unreachable` or `504 upstream_timeout`. Raise the second for tools that answer in JSON after a long run. Streams (SSE) are not cut by it.

## Kubernetes (Helm)

The repository has a Helm chart in `deploy/helm/attenuo`. It is not published to a chart repository: install it from a checkout of the release you run. It runs one `attenuo-server` pod from the release image, and its values are explained in the chart's `values.yaml`.

```sh
kubectl create namespace attenuo
kubectl -n attenuo create secret generic attenuo-admin \
  --from-literal=admin-token="$(openssl rand -hex 32)"

helm install attenuo deploy/helm/attenuo -n attenuo \
  --set publicUrl=https://attenuo.example.com \
  --set-file config=attenuo.toml \
  --set-file policy=policy.cedar \
  --set adminToken.existingSecret=attenuo-admin
```

What you give it:

- `publicUrl` (required): the `https://` URL agents use. The chart does not turn on attenuo's own TLS (`[server.tls]`), so terminate TLS at an ingress or gateway (`ingress.enabled`, or your own). An `http://` URL is refused unless `allowInsecureHttp=true`.
- `config` (required): your `attenuo.toml`, stored in a Secret. Leave out `[server] listen` and `public_url`, `[admin] listen`, `[policy] policies_path`, `[audit] sqlite_path` and `[issuer] private_key_pem_path`: the chart sets them through `ATTENUO__...` environment overrides, which win over the file. `existingConfigSecret` names a Secret you manage instead.
- `policy` (required): your Cedar file, stored in a ConfigMap (`existingPolicyConfigMap` for your own).
- `adminToken.existingSecret`: the Secret with the admin bearer. Do not put the token in `config`.
- `issuerKey.existingSecret` (recommended): the Ed25519 issuer key from a Secret. Without it the server creates a key on the data volume on first start, and losing the volume then changes the key that every token and audit checkpoint is verified with.

What the chart decides, and why:

- **One replica, `strategy: Recreate`, a `ReadWriteOnce` volume.** One process may open the SQLite file ([One process per file](#one-process-per-file)). There is no replica count to set with SQLite, and a rollout has a short gap in service. With `store.backend=postgres` the chart runs two or more replicas instead, with no volume, a rolling update and a disruption budget; see [high availability on Kubernetes](high-availability.md#on-kubernetes).
- **The data volume is kept.** The claim carries `helm.sh/resource-policy: keep`, so `helm uninstall` does not delete the audit log. Delete the claim yourself when you mean to.
- **The admin API listens on loopback inside the pod.** No other pod can reach it, and no Service or Ingress points at it. Reach it with `kubectl -n attenuo port-forward deploy/attenuo 9102:9102`, then `attenuo --server http://127.0.0.1:9102 ...`. `admin.service.enabled=true` makes it listen on the pod's address and adds a ClusterIP Service for clients inside the cluster. Every pod the network policy lets through can then reach it, so add a NetworkPolicy.
- **The pod is locked down.** It runs as uid 10001 with a read-only root filesystem, no capabilities, no privilege escalation, the default seccomp profile and no service account token.
- **Probes.** Liveness and startup ask `/healthz`, readiness asks `/readyz` ([Health and readiness](#health-and-readiness)).
- **A change to `config` restarts the pod.** The config is read at start, and the chart puts its checksum on the pod. With `existingConfigSecret`, and after changing the admin token's Secret, restart it yourself: `kubectl -n attenuo rollout restart deploy/attenuo`. The policy needs no restart: after changing it, wait for the ConfigMap to reach the pod (up to about a minute) and run `attenuo policy reload`.
- **Files the config names must be mounted.** The root filesystem is read-only. For `[issuer] previous_key_paths` and `previous_audit_key_paths` (key rotation), `[policy] catalog_path` and `schema_path`, and the `ca_pem_path` keys, use `extraVolumes` and `extraVolumeMounts`.
- **Start and stop.** The startup probe waits up to 5 minutes (`startupProbe.failureThreshold`), because schema migrations run before the server answers; raise it for a very large audit log. The pod gets 35 seconds to shut down (`terminationGracePeriodSeconds`).

`metrics.enabled=true` opens the metrics listener on port 9100 in the pod and adds a ClusterIP Service of its own (`attenuo-metrics`) for a scraper inside the cluster. It is never added to the main Service, which may be a LoadBalancer. Metrics have no authentication, so restrict the port with a NetworkPolicy.

For production, also read [Kubernetes hardening](kubernetes-hardening.md): the chart's security defaults, the optional NetworkPolicy and PodDisruptionBudget, image digests and why there is one replica.

Tested by `scripts/helm-smoke.sh` (the CI job `helm chart`): template checks for the defaults, every optional part and every value the chart refuses, then an install into a kind cluster with the published 0.6.0 image, where a token is minted and exchanged, one call is allowed and one denied through the proxy, the pod is deleted and the new pod still verifies the old token and the audit chain, and a changed config rolls the pod. The cluster test runs the published image, not a server built from the same commit. Not tested: a cloud provider's cluster, an ingress controller, and upgrades between chart versions.

## Health and readiness

`GET /healthz` returns `{"status":"ok","version":"..."}` with HTTP 200. It is a liveness check only. It does not open the database, check disk space or contact an identity provider. A server whose SQLite file is read-only or full still answers `ok`, and then denies every call.

`GET /readyz` is the readiness check. It reads the head of the audit log and one row of the lease store, and checks whether the last audit append failed. It answers 200 `{"ready":true,"checks":{"audit":"ok","audit_append":"ok","leases":"ok"}}` when all is well, and 503 with `"error"` on the failing check otherwise, for example `{"ready":false,"checks":{"audit":"ok","audit_append":"error","leases":"ok"}}`. A full disk is the usual cause of `audit_append`: reads still work, but every append fails and every decision is denied with `audit_error`. The check writes nothing; it clears with the next append that succeeds. Because an instance out of rotation gets no traffic, and so no append that could clear it, it also clears 30 seconds after the failure if nothing was appended since: the instance is then offered traffic again, and the next failed append takes it out again. Alert on `audit_append_errors_total` rather than on the flapping. Point a load balancer or Kubernetes `readinessProbe` at it; keep `/healthz` for the liveness probe so a full disk takes the instance out of rotation instead of restarting it. Where there is no HTTP client to probe with (the release image has no `curl`), `attenuo health` asks `/healthz` and `attenuo health --ready` asks `/readyz`, exiting 0 or 1 ([CLI reference](../reference/cli.md#health)). It needs no credentials, so the body names only the check and `ok` or `error`; the storage error (SQLite message, file path) is written to the server log at `warn` level.

Startup is quick: parse config, load the key, open SQLite, load policy. Config, policy or catalog errors stop the process with a message instead of starting a half-working server.

Reloading policy does not need a restart: `attenuo policy reload`. A bad policy file leaves the old policy in force. Changing the config file, the catalog or the key does need a restart.

## What to monitor

Enable the Prometheus endpoint with a separate listener, so it is never exposed on the proxy port by accident:

```toml
[metrics]
enabled = true
listen = "127.0.0.1:9100"
```

`GET http://127.0.0.1:9100/metrics` has no authentication. Keep it on loopback or a private network and scrape it from there. The server refuses to start when `listen` is not a loopback address, unless you also set `allow_public = true` (it then logs a warning); do that only for a private interface that network policy protects, since decision counts by reason are served to anyone who can connect. The API port does not serve `/metrics`. Every series is prefixed `attenuo_`; the full list, with types, labels and help text, is in the [HTTP API reference](../reference/http-api.md#metrics). The metrics are not pushed over OTLP: to get these series into an OpenTelemetry collector, scrape this listener with the collector's Prometheus receiver. Traces are exported over OTLP with `[telemetry]`; see [Observability](observability.md). The ones to watch first:

| Series | What it tells you |
|---|---|
| `decisions_total{decision, reason}` | Allows and denies by reason code. A jump in one reason is the first sign of a misconfigured client, an expired lease population or a prompt-injected agent. |
| `audit_append_errors_total` | Every one denied a call (`audit_error`). Should stay at 0. |
| `requests_shed_total`, `requests_rate_limited_total{limit, cause}`, `request_timeouts_total{kind}` | `[limits]` at work: requests refused because `max_in_flight` were running or because there was no room for a long body, refused by a rate limit (`cause="table_full"` means `rate_limit_max_keys` is too small for the number of callers), and past a deadline. A steady rise in shed requests means the server is at capacity. |
| `client_auth_failures_total{kind, reason}`, `admin_auth_failures_total{reason}` | Failed sign-ins: `[[agents]]` and `[[peps]]` credentials refused, by the kind of credential, and admin bearer tokens refused. Each is also a warning in the log, at most once a minute per address (or per configured client), with the address, the client id (an unknown one cut short) and how many failures were left out since the last line. A steady rise from one address is someone guessing; a rise for one configured client is usually a stale secret or key. `requests_rate_limited_total{limit="token_unauthenticated"}` and `{limit="admin_failed_auth"}` show the limits refusing. |
| `audit_append_shed_total{cause}` | Audit appends that failed fast instead of waiting for the writer: `timeout` (no answer within `[audit] append_timeout_seconds`, usually a stalled disk) or `queue_full`. Each denied a call with `audit_error`. Should stay at 0. |
| `authorize_duration_seconds`, `proxy_stage_seconds{stage}` | Decision time and where it goes. |
| `budget_exhausted_total{kind, at}`, `budget_charges_total{kind}`, `budget_refunds_total{source}` | Run limits (ADR-0010) being hit, spent and given back. `at="charge"` means two calls of one run raced for the last of a budget. |
| `approvals_created_total`, `approvals_decided_total{outcome, by}`, `approvals_consumed_total{by}`, `approvals_expired_total` | The approval queue: created minus decided is what people still have to answer; expired attempts mean approvals answered too late. |
| `results_recorded_total{label}`, `taint_matches_total{decision}`, `index_incomplete_decisions_total{decision}` | Output labelling (ADR-0009): untrusted results coming in, destructive calls that carry text copied from them, and decisions in runs that have read [more than the server indexed](writing-policies.md#when-a-run-has-read-more-than-the-server-indexed). |
| `run_lock_wait_seconds` | Contention on the per-run lock (SR-55) between calls of one delegation run that has limits or keeps run usage. |
| `turn_wait_seconds` | With tenancy on: how long policy work waits for its turn (`[limits] max_decisions_at_once`). Work waits only while other work of its own tenant runs, so a rise means that a tenant asks for more at once than its turns can do: one tenant with many calls is enough. |
| `audit_checkpoint_last_timestamp_seconds`, `audit_wal_last_complete_timestamp_seconds`, `audit_wal_checkpoints_total{result}`, `audit_wal_backstops_total` | Signed checkpoints and the SQLite WAL checkpointer keeping up. |
| `audit_sink_dropped_total`, `audit_sink_oldest_undelivered_timestamp_seconds` | Checkpoints not leaving the host. |
| `audit_checkpoint_signer_failing`, `audit_unsigned_tail` | The checkpoint signer cannot sign (Vault down, say), and how many audit entries no checkpoint covers yet. The tail stays near `checkpoint_every` with a healthy signer; while the signer fails it grows, and at its bound the server refuses calls. Alert when `audit_checkpoint_signer_failing` is 1 for more than a minute. |
| `audit_checkpoint_signer_latched`, `audit_checkpoint_refused_rows_total` | The signer found an audit row changed or damaged (see [When the checkpoint signer finds a bad audit row](#when-the-checkpoint-signer-finds-a-bad-audit-row)). Page on any rise of the counter and on the latch at 1: both mean something wrote to the database file. |
| `audit_single_writer_latched` | Another process wrote to the audit log, and the server stopped writing to it (see [When another process writes to the audit log](#when-another-process-writes-to-the-audit-log)). Page on 1: the server denies every decision that needs a record, also after a restart, until the operator acknowledges it. |
| `audit_single_writer_marker_unwritten` | 1 while the latch marker is not yet in the database file (the other writer holds the file's write lock; the server keeps trying). Alert if it stays 1: a server stopped in that state leaves no marker, and the next start trusts the file. |
| `audit_db_size_bytes`, `audit_db_free_bytes`, `audit_pruned_entries_total` | The database file's size and the part of it on SQLite's free list, as a trend, and the entries prunes of the log (`[audit.retention]`) have deleted. |
| `audit_auto_prune_runs_total`, `audit_auto_prune_last_run_timestamp_seconds`, `audit_prune_last_timestamp_seconds` | With `prune = "auto"`: alert on any `outcome="failed"`, and on a last run or a last prune older than you expect (see [Pruning on a timer](#pruning-on-a-timer)). |
| `approval_notify_dropped_total`, `approval_notify_outbox_rows` | `[approvals.notify]` notices given up, and notices stored but not yet delivered. The outbox count staying up means the receiver is down; the notices survive a restart. |
| `outgoing_tls_key_exchanges_total{to,key_exchange}` | TLS connections attenuo made, by what they went to and by key exchange. Anything but `x25519mlkem768` is a server whose traffic with attenuo can be recorded now and decrypted by a quantum computer later ([quantum-safe key exchange](#quantum-safe-key-exchange)). |
| `tls_handshakes_total{key_exchange}` | With `[server.tls]` or `[admin_ui.tls]`: handshakes by key exchange. Anything but `x25519mlkem768` is a client whose traffic can be recorded now and decrypted by a quantum computer later ([quantum-safe key exchange](#quantum-safe-key-exchange)). |
| `tls_certificate_not_after_timestamp_seconds`, `tls_certificate_reloads_total{result}`, `tls_handshake_failures_total{reason}` | With `[server.tls]`: when the certificate in force expires (alert well before), reloads that were refused (`result="failed"`), and failed handshakes. A rise in `reason="peer_alert"` after a renewal means clients do not trust the new certificate. |
| `client_certificate_crl_unchecked_total{list}` | Only under `tls_client_crl_missing = "allow"`: client certificates accepted with no revocation check, through an intermediate CA the client sent that has no CRL in its entry. Any increase means revocation does not cover those clients; a warning names the intermediate. |
| `lease_notify_dropped_total`, `lease_notify_outbox_rows` | The same for `[leases.notify]` revocation notices. A dropped one costs only time: the PEP still learns of the revocation when it next asks. |

The [Prometheus alert rules](https://github.com/attenuo-dev/attenuo/blob/main/deploy/prometheus/alerts.yml) keep each scrape target's labels. Check the rules and their sample inputs from the repository root.

```sh
cd deploy/prometheus
promtool check rules alerts.yml
promtool test rules alerts.test.yml
```

Copy `alerts.yml` to the Prometheus host, add its path under `rule_files` in your Prometheus configuration and reload Prometheus. Keep the test file out of that directory if you load rules with a wildcard.

Tune these thresholds to your traffic and scrape interval.

- An audit append error or a dropped sink record in the last five minutes triggers an alert.
- The signed checkpoint alert needs decisions on the **same target** in the last 15 minutes. It fires when the checkpoint stays over 900 seconds old for five minutes. This assumes the default `[audit] checkpoint_interval_seconds = 300`. The timestamp starts at zero, so the alert can be pending until the first signature. Allow more time if you increase the signing interval.
- The SQLite WAL alert runs independently of decisions. It fires if the last complete round stays over 300 seconds old for five minutes. A rising `audit_wal_backstops_total` means the background checkpointer fell behind the writer. Check disk latency and long reads.
- The five-minute budget refusal rate must exceed five times the rate from one to two hours ago plus 0.1 refusals per second for ten minutes. This comparison needs historical samples.
- A p99 run lock wait above 50 ms for ten minutes can mean too many concurrent calls in one limited run.

Also probe `/readyz` for HTTP 503, monitor scrape failures and watch for a rising share of `reason="lease_expired"`.

Beyond the metrics, watch these:

From the process and the host:

- The process is alive, and `/healthz` answers.
- Disk space under the SQLite directory.
- The file size of the SQLite database, as a trend.

From the logs:

- `warn` lines. A rise in rejections can mean a misconfigured client or an attack.
- `503` answers from `POST /token` with `jwks_unavailable`. That is your identity provider, the network path to it, or a certificate attenuo does not trust; the `warn` line (`IdP JWKS unavailable`, or `actor token issuer JWKS unavailable`) names the issuer (or the `[[actor_trust]]` entry) and the cause, the answer does not. `IdP JWKS unavailable` is written at most once a minute per issuer, and `actor token issuer JWKS unavailable` at most once a minute per `[[actor_trust]]` entry, each with `suppressed`, the number of lines left out since; the others are at debug level. Console sign-in's lines about its provider (discovery, token endpoint, keys) are bounded the same way, per kind and issuer.
- `error` lines `request failed` (the server's own `5xx` answers) and `response failed` (any `5xx` the HTTP layer saw). Each is written at most once a minute per kind of failure (status and code for the first, status for the second), with `suppressed`; the rest are at debug level, so a caller that keeps hitting a failing route cannot fill the log. The first line of a new kind of failure is written at once. The metrics still count every answer.
- `warn` lines `client JWKS unavailable`. An agent or PEP with `jwks_url` whose key set attenuo cannot fetch, or refuses (a private key in it, say). The line names the client and the cause, once per failed fetch; the requests refused while the next fetch waits (5 seconds) are logged at debug level only. The client is answered `401 client_authentication_failed`, as an unknown client is, so look at the log, not the answer.

From the audit log (`GET /admin/audit`, `attenuo audit tail`):

- The count of denies by reason. A jump in `capability_denied` or `policy_deny` for one agent often means a prompt-injected agent. A jump in `lease_expired` means agents that stopped renewing. `lease_revoked` denies after a revocation, under `initialize`, `tools/list` or a tool, mean an agent or its client is still using the revoked token.
- Any `audit_error`, `lease_error` or `policy_error`. These are internal failures and every one denied a call.
- Any `chain_not_issued`. The token's signature is good and its leases are live, but the lease store has another chain on record for them. The server records the chain before it hands out a token, so its own tokens do not get this answer. The reason means that the signing key was used somewhere else, or that the lease store was changed by something other than attenuo. The `warn` line `a chain is not the one this server issued for its leases` names the tenant, the run (`chain_id`), the hop and its lease; an action search and `GET /approvals/{id}` write that line and no `deny` record. If you cannot explain it, treat the key as known to someone else and follow the emergency steps at the end of [Key rotation](#key-rotation). An enforcement point that sends chains without a token gets a 403 with the same code, which says only that the chain it sent is not one this server issued.
- `token.root` rows per user and agent. Root mints are the entry point of every chain.
- `audit verify` on a schedule. It exits 2 on a broken chain or an invalid checkpoint, 3 when the log holds [records of a later version](../reference/cli.md#records-of-a-later-version) and nothing else is wrong, and 1 when it could not check (server unreachable, bad admin token). Alert on every status but 0.
- The checkpoint `seq` should only grow. Compare each reading with the last.

If you run a second system that needs to react to revocations, such as an AuthZEN PEP, it learns of a revocation when it asks. To tell it sooner, set [`[leases.notify]`](../reference/config.md#leasesnotify): the server then `POST`s a signed `lease.revoked` notice to a webhook after each revocation. Give it its own secret in `ATTENUO_LEASE_NOTIFY_SECRET`. The notice is a hint. It can be late or lost, so the PEP should still ask, or cache an allow only briefly. See [Revocation notices](../reference/authzen.md#revocation-notices).

### Responding to an alert

Map the example owners below to your own on-call rotation before enabling the
rules. Route by alert name and the target's environment and cluster labels.
The sample `runbook_url` links follow the main branch. For a pinned deployment,
point them at the matching revision of this guide.

Record the affected target, the UTC interval and any recent deployment or
configuration change. Keep tokens, raw arguments and private keys out of incident
tickets. Confirm scrapes still arrive before treating a quiet graph as recovery.

#### AttenuoAuditAppendFailed

The service operator should check `/readyz`, storage errors, free space and
database connectivity on the affected node. An append failure can deny a call.
Escalate persistent failures to the database operator. If verification fails,
preserve the files and involve the security responder before any repair. Check
that new entries appear, `attenuo audit verify` succeeds and the error counter
stops increasing under traffic.

#### AttenuoAuditSinkDropped

The operator of the checkpoint destination should check delivery errors,
credentials and the age of the oldest undelivered checkpoint. This counter
tracks dropped queued checkpoints, not deleted audit rows. Escalate to the
audit owner if the destination cannot confirm receipt. Check the queue drains,
the drop counter stops growing and a newer checkpoint arrives off the host for
each affected chain.

#### AttenuoCheckpointStale

The signing service operator should compare the signed sequence and timestamp
with recent decisions on this target, the unsigned tail and
`attenuo_audit_checkpoint_signer_failing`. Check access to the configured signer.
If the log reports an inconsistent row, follow
[the bad audit row procedure](#when-the-checkpoint-signer-finds-a-bad-audit-row)
and involve the security responder. Confirm a new signed checkpoint verifies
and the unsigned tail falls while decisions continue.

#### AttenuoWalCheckpointStale

The SQLite host operator should check disk latency, free space and long-running
read transactions. Escalate to the storage owner if the WAL keeps growing or
space runs low. Never remove a live WAL. Confirm the last complete checkpoint
timestamp advances and WAL growth settles. This check concerns SQLite writes,
separate from signing the audit log.

#### AttenuoBudgetExhaustedSpike

The calling application's owner should break down
`attenuo_budget_exhausted_total` by `kind` and `at`, then compare retries and
recent changes to delegation limits. Stop a retry loop at the caller. Escalate
unexpected activity to the security responder before considering any limit
increase. Check that the refusal rate returns to its usual range under
comparable traffic and intended limits still hold.

#### AttenuoRunLockWaitHigh

The application owner should compare concurrency within a run with request
latency and the rate of calls. Reduce unnecessary parallel work on that run.
If unrelated runs slow down too, involve the service operator to check CPU
and storage contention. Confirm the p99 wait falls below the configured
threshold at comparable load.

## Upgrades

[Upgrading](upgrading.md) has the version policy, a checklist and the steps. Until 1.0, minor versions can change the config, the token format and the database layout. Read the [CHANGELOG](https://github.com/attenuo-dev/attenuo/blob/main/CHANGELOG.md) before every upgrade, and back up the database and the key first. Tokens issued by one version may not verify on the next. Plan to re-mint.

### The database schema

The SQLite file carries a schema version (SQLite's `user_version`). Each build knows the newest version it can read, and upgrades the file to it when it starts. An upgrade of the database goes like this:

1. Stop the old server, and wait until it has exited (it holds the [single-writer lock](#one-process-per-file)).
2. Back up the file with `sqlite3 attenuo.sqlite ".backup '/backups/attenuo-before-upgrade.sqlite'"`, or copy `attenuo.sqlite`, `-wal` and `-shm` together while nothing runs. This backup is the only way back.
3. Start the new binary. Before it serves anything, it brings the file to its schema version, each step in one transaction, and logs it (timestamps left out):

   ```text
   INFO attenuo_server::state: database schema migrated path="/var/lib/attenuo/attenuo.sqlite" from=0 to=13
   INFO attenuo_server::state: audit store opened (WAL) path="/var/lib/attenuo/attenuo.sqlite" durability=normal wal_checkpoint_seconds=5 schema_version=13
   ```

   `from=0` is a new file or one written before schema versions existed; a file from a build whose newest version was 1 to 12 shows `from=1` to `from=12`. Every start logs `schema_version` on the `audit store opened` line, so the version a server runs on is in its start-up log. A step that fails leaves the file at the version before it, and the server does not start; the error names the step.

Rules that follow from this:

- **There is no downgrade.** An older binary refuses a file a newer one has migrated, before it reads or writes anything:

  ```text
  Error: opening audit log /var/lib/attenuo/attenuo.sqlite

  Caused by:
      the database has schema version 2, written by a newer attenuo; this build reads schema versions up to 1. Run the newer binary, or restore the backup taken before upgrading: there is no downgrade
  ```

  To go back, restore the backup from step 2. Whatever happened after the upgrade, decisions and revocations included, is not in it (see "Know what a restore does" under [Backup](#sqlite-file-placement-and-backup)).
- **A file from before schema versions** (any build before this was added) is adopted as version 1 at the first start: tables and indexes that came later are created, the two `approvals` columns that came later are added, and no row changes, so the audit chain, its head and the signed checkpoints stay as they were. A log written before records had `kind` and `chain_id`, or hashed before RFC 8785 canonical JSON, is refused as before: move it aside and start a new file.
- **Version 2** rebuilds the `approvals` table so that an approval's position, which `GET /admin/approvals` pages by, is never given twice. Every approval keeps its values and its place in the order; the step copies the table once, which is quick for any number of approvals a server keeps. A build that reads only version 1 refuses the file afterwards, as above.
- **Version 3** adds the `used_credentials` table, which records the single-use credentials the server has accepted (ID tokens, ID-JAGs, actor tokens, exchanges, approval ID tokens) so that they stay used across a restart. It starts empty and no other table changes. The upgrade restart is the last one that forgets a credential: one redeemed by the old binary and not yet expired can be redeemed once more after it. A build that reads only version 2 refuses the file afterwards.
- **Version 4** adds a nullable `issuer` column to `lease_subjects`: the server now records the originating user's IdP issuer with the subject of each lease it issues, which the admin lease tree needs to find the run's per-user windows. Existing rows keep their subject and get no issuer; the lease tree of a run issued before the upgrade answers `user_windows: null`. A build that reads only version 3 refuses the file afterwards.
- **Version 5** adds the `audit_anchors` table of audit retention ([ADR-0015](../decisions/0015-audit-retention.md)): one row per prune of the log, holding the signed anchor (the last seq pruned and its hash, the prune record's seq and hash, the previous prune's boundary, the archive digest, the time, `kid` and signature) and the deletion state (`deleting` until the pruned rows are gone, then `done`). It starts empty and no other table or row changes, so a log that is never pruned verifies exactly as before. A build that reads only version 4 refuses the file afterwards.
- **Version 6** adds a nullable `x5t_s256` column to `approvals`: the TLS client certificate thumbprint of the request that asked for an approval, so that only a request showing that certificate consumes it ([ADR-0027](../decisions/0027-approval-holder-binding.md)). Existing approvals, pending or granted, get none and are used as before. A build that reads only version 5 refuses the file afterwards, so an older binary never consumes an approval it cannot check.
- **Version 7** adds the `lease_resources` table: the RFC 8707 resources of the token each lease was issued for ([ADR-0032](../decisions/0032-resource-indicators.md)). Existing leases have no row and are bound to no resource, as they were. A build that reads only version 6 refuses the file afterwards.
- **Version 8** adds the `lease_cnf` table: the `cnf` thumbprint of the token each lease is issued for, or a note that it has none ([ADR-0033](../decisions/0033-refusing-twin-approvals.md)). With it, a PEP's unsigned AuthZEN chain cannot open an approval for a hop whose token is bound. Existing leases have no row, and their binding is unknown: until they end, a PEP's unsigned call that the policy gates for any hop of a run that was live at the upgrade is refused `approval_holder_required` (the hop's own requests are decided as before). Plan the upgrade for a quiet time if a PEP gates calls on the unsigned path. A PEP that polls its own pending approval from before the upgrade by repeating the call gets `approval_holder_required` until it is granted; then the retry consumes it. Stop every old process before the new one starts, as [one process per file](#one-process-per-file) already requires: an old process that kept writing would mint leases without a binding row, which read as unknown and are refused for a PEP. A build that reads only version 7 refuses the file afterwards.
- **Version 9** adds the `audit_export_cursors` table: one row per `[[audit.export]]` sink, with how far it has delivered, a batch it has in flight and the records a prune dropped before it delivered them ([ADR-0036](../decisions/0036-audit-export-to-siem.md)). A file without sinks gets an empty table, and nothing else changes. A build that reads only version 8 refuses the file afterwards.
- **Version 10** adds the `run_span_counts` table: how many span-index rows (`run_spans`) each run holds, filled from the rows already in the file in the same transaction. Each piece of code that writes `run_spans` writes the count in its own transaction, and a trigger refuses an update of a `run_spans` row. With it a tool result checks the run's span cap by reading one row, instead of every span the run has stored. Limits, eviction and every other row are unchanged. A count that differs from its rows is recounted and logged as an error when the server finds it: at every open, which compares each run's count with its rows (and makes the table again from the index if it is missing), and when a tool result shows it. `attenuo audit verify` (`span_counts_ok: false`) and `attenuo audit backup` report it as a failure; the chain's `ok` is not changed by it. A build that reads only version 9 refuses the file afterwards.
- **Version 11** adds a `tenant` column to each lease-store table (leases and their records, run state, approvals, run-limit counters and charges, per-user windows and session bindings), with every existing row the default tenant's ([ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md)). Adding the column does not rewrite the tables, so the step takes the same time on a large file. Two parts are written again: `lease_sessions`, rebuilt with the tenant as the first part of its key, and one index of the span table, made again with the tenant in it. Both are bounded by retention. A single-tenant server answers as before. A build that reads only version 10 refuses the file afterwards.
- **Version 12** adds the `console_logins` and `console_sessions` tables for console sign-in (`[admin_ui.oidc]`, experimental): the sign-ins in progress and the sessions, each kept as SHA-256 digests only. Both start empty and no other table changes. A build that reads only version 11 refuses the file afterwards.
- **Version 13** changes nothing in a SQLite file but its version number. The same step turns on row-level security on the experimental Postgres store ([high availability](high-availability.md#refusals-at-start)), which SQLite does not have. A build that reads only version 12 refuses the file afterwards.
- **Version 14** adds the empty tables of one audit chain per tenant (`chain_meta`, `tenant_audit`, `tenant_checkpoints`, `tenant_audit_anchors`) and their guards. The default audit log and its checkpoints do not change. A build that reads only version 13 refuses the file afterwards.
- **Version 15** changes the guards of the tenant chain tables so that a tenant's chain is pruned as the default chain is, and adds an index on `tenant_audit`. No row is rewritten. A build that reads only version 14 refuses the file afterwards.
- **Version 16** adds the indexes the server counts each tenant's quotas through (partial indexes of the unrevoked leases by `(tenant, expires_at)` and of those whose expiry is not written in UTC, and the same two of the pending approvals), and a `tenant` column on `used_credentials` with its index, so that each tenant's count of single-use markers is restored after a restart. Every existing marker is the default tenant's. No row is rewritten; building the indexes reads those three tables once. A build that reads only version 15 refuses the file afterwards.
- **Version 17** adds the tenant of each stored notice (a `tenant` column on `notice_outbox`, `'default'` for every existing row) and an empty table, `tenant_export_cursors`, for the `[[audit.export]]` cursors of the tenants' own audit chains. Each tenant's notifier reads, settles and prunes only its own notices, also after a restart. No row is rewritten and no table is copied. A build that reads only version 16 refuses the file afterwards.
- **Version 18** adds the record format gate and the tenancy markers ([ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md)): one row in `audit_meta` (`min_reader_version` = 1) with triggers that keep it and the tenancy markers, an empty `tenant_names` table, triggers on the tenants' chain tables that refuse or ignore an `INSERT OR REPLACE` of a row already there, and a trigger on the audit tables that refuses a record of format 2 while `min_reader_version` is below 2. No row is rewritten. A build that reads only version 17 refuses the file afterwards, and from this version every open refuses a file whose `min_reader_version` is above what the build reads.
- **Version 19** lets a tenant's audit chain start with a chain imported from a single-tenant store ([ADR-0039](../decisions/0039-multi-tenancy-and-console-sso.md)): `chain_meta` is copied, one row per tenant chain, into a table with a `base_seq` column (0 in every existing row) and the checks of both forms of a chain, and the guards of the tenant chain tables are made again. No other row is rewritten, and every existing chain verifies as before. A file whose `chain_meta` holds a `tenant` that is not text is refused by the step and stays at version 18. A build that reads only version 18 refuses the file afterwards. Only `attenuo tenant import` writes such a chain ([Importing a tenant](importing-a-tenant.md)). It keeps the source's public keys in the store's import marker, and they count for the imported section only. The tenant needs a signing key of its own; the source's key is refused (`tenant_key_imported`). Give `attenuo audit verify --tenant` the source's keys with `--source-jwks`, not with `--jwks`. The server checks each imported chain against its import marker, and the marker against the pin in the config ([`[tenancy.imports.<tenant>]`](../reference/config.md#tenancyimportstenant)), and holds a tenant whose import does not agree. That does not make the rest of a SQLite file trustworthy, so do not turn tenancy on over a file that anyone else could have written ([threat model](../spec/threat-model.md), imported audit chains).
- **Version 20** changes nothing in a SQLite file but its version number. The same step gives key ceilings a chain on the experimental Postgres store. A build that reads only version 19 refuses the file afterwards.
- **Version 21** holds the schema of customer-held encryption keys ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md)): the empty tables `encryption_keys`, `encryption_state` and `encryption_forget`, and guards for sealed audit rows. Encryption cannot be turned on yet. A record id must now be unique among the rows each audit chain holds: the step builds those indexes again, and a file that holds one id twice in a chain is refused by the step and stays at version 20. A build that reads only version 20 refuses the file afterwards.
- **Version 22** adds the accounts and groups of console operators ([ADR-0045](../decisions/0045-saml-and-scim-for-console-operators.md)): the tables `console_accounts`, `console_groups`, `console_group_members` and `console_scim_state`, all empty, the column `started_at_change` on `console_logins` (0 in every existing row), and the columns `external_id` and `client_id` on `console_sessions` (empty in every existing row). No row is rewritten and no table is copied, and sessions go on. Only [SCIM for the console](console-scim.md) fills the new tables, and it is off by default. A build that reads only version 21 refuses the file afterwards.
- **Version 23** adds one empty table, `delegated_keys`, for the certificates of delegated token keys ([ADR-0041](../decisions/0041-cloud-kms-and-hsm-signers.md)), with an index and with triggers that keep each row as it was written, but for the time a key is withdrawn. No setting turns such keys on yet, so no server writes the table. No other table is read or changed, so the step takes the same time on a large file. Once servers write rows, none is deleted: with the planned default there is about one row an hour for each tenant that signs this way, of less than 1 KB. A build that reads only version 22 refuses the file afterwards.
- **Version 24** adds one index, `tenant_audit_admin_idx`, over the allowed administrative records of each tenant's audit chain. No row is rewritten. The step reads the tenants' audit chains once; the table is empty without tenancy. A build that reads only version 23 refuses the file afterwards.
- **Version 25** changes nothing in a SQLite file. It is a step of the experimental Postgres store: a table for the tenants' part of the digests in force. A build that reads only version 24 refuses the file afterwards.
- **Version 26** changes nothing in a SQLite file. It is a step of the experimental Postgres store: room for a second ceiling of an audit key that is dropped twice. A build that reads only version 25 refuses the file afterwards.
- **Version 27** adds one empty table, `sink_notes`: for each audit chain and each `[audit.sink]` it was used with, the newest checkpoint that the sink took. No other table is read or changed, so the step takes the same time on a large file. On Postgres it changes nothing. A build that reads only version 26 refuses the file afterwards.
- **Version 28** changes nothing in a SQLite file. It is a step of the experimental Postgres store: an empty table for the wrapped keys that a rotation of the customer's key replaces. A build that reads only version 27 refuses the file afterwards.
- **Version 29** drops the table `console_logins`: a console sign-in in progress has no row any more, it is kept in the browser's login cookie ([ADR-0050](../decisions/0050-console-sign-in-without-a-stored-start.md)). It adds the empty table `console_used_sign_ins` (the SHA-256 of the `state` of each sign-in that was used, for 20 minutes) and the column `cancel_counter` on `console_scim_state`. Whoever is signing in to the console during the upgrade starts again. No other table is read or changed. A build that reads only version 28 refuses the file afterwards.
- **Version 30** adds the column `left_out` to `run_labels` and the columns `index_incomplete` and `args_left_out` to `approvals`: whether a run has read [more than the server indexed](writing-policies.md#when-a-run-has-read-more-than-the-server-indexed), and what an approval shows of it. No row is rewritten. A run in progress during the upgrade counts as one that has. A build that reads only version 29 refuses the file afterwards.
- **Version 31** adds one empty table, `key_history`, for the history of the signing keys: which key signed the audit log or the tokens, from when on, and where it was held. Triggers let a row only be added, one after the other. No server writes the table yet. No other table is read or changed, so the step takes the same time on a large file. A build that reads only version 30 refuses the file afterwards.
- **Version 32** adds one empty table, `user_connections`, for the sign-ins of users at the tools behind attenuo ([ADR-0046](../decisions/0046-per-user-upstream-credentials.md) section 8), with indexes and with triggers that keep whose a row is. No server writes it yet. Once one does, the user and the token are stored only encrypted. No other table is read or changed, so the step takes the same time on a large file. A build that reads only version 31 refuses the file afterwards.
- Several servers on one file are already ruled out by the lock, so a migration never races a running server.

**Run limits need every server on 0.1.0 or later.** A `limits` block in a capability is an open field that older servers accept and ignore, so a token whose budget says "at most 2 payments" is unlimited when an older binary checks it (any build from `main` before run limits landed on 2026-10-24). Nothing fails and nothing is logged: the decision record of the old server simply has no `budget` member. Until every replica, and every external PEP that reads `limits`, runs 0.1.0 or later, do not rely on a limit for safety; use a Cedar `forbid` for the same call, or an approval, and add the limit on top. Check the mixed-version window with `attenuo audit tail --json`: a `decision` record for a limited capability without `budget` came from an old server. (The injection-suite runner probes for this before its limits arms and refuses to run them against an old server.)
