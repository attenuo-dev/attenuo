# CLI commands

The `attenuo` binary comes from the `attenuo-cli` crate. It talks to a running attenuo server over HTTP, except for `key gen` (`--dpop` and `--client`), `admin operator new` and `admin operator hash`, `policy lint`, `policy test` with `--via local` (the default), `token inspect` without `--verify`, `audit verify --file` with `--jwks`, and `approval verify` with a `--jwks` file, which run offline, `stdio-bridge`, which serves a local STDIO MCP server over HTTP and talks to no attenuo server, and `init`, which writes a starter configuration and talks only to the MCP server it is for. `connect` talks to the attenuo server, but over STDIO on its own side: it is started by a desktop MCP client, not typed.

```
attenuo [--server URL] [--json] <command>
```

## Global options

| Option | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `--server`, `--url` | `ATTENUO_SERVER` | `http://127.0.0.1:8080` | Base URL of the attenuo server. Goes before the subcommand. Every request goes here, except requests to `/admin/*` when `--admin-server` is set. Give the final URL: the CLI follows no redirect (SR-112), and a 3xx answer is an error (exit 1) naming the URL, the status and the `Location`, for example `error: http://attenuo.internal:8080/token answered 308 Permanent Redirect (Location https://attenuo.internal/token); attenuo does not follow redirects, so --server must be the final URL, the one that answers without a redirect`. The same holds for `--admin-server` and for an `approval verify --jwks` URL. When one of the three is `http://` to a host that is not loopback, a command that sends a request there prints one warning to stderr, `warning: --server is http:// to a host that is not loopback, ...` (`connect` starts the line with `attenuo connect: `), and goes on: tokens and secrets, and the keys a token is verified with, then cross the network in cleartext. |
| `--admin-server URL` | `ATTENUO_ADMIN_SERVER` | `--server` | Base URL of the admin API, for a server with `[admin] listen` ([network exposure](../guides/deploying.md#network-exposure)): the main listener answers `/admin/*` as an unknown path. Every request to `/admin/*` goes here. Those are the requests of `token root`, `lease`, `audit` other than `audit verify --file`, `approval list`, `show`, `grant` and `decline`, `budget refund`, `connection delete`, `encryption export-keys`, `policy reload`, `show`, `check` and `evaluate`, `policy test --via admin-evaluate`, `admin operator reload`, `admin agent reload`, `admin key reload` and `admin tls reload`. Everything else, including `health`, the JWKS that `token inspect --verify` and `approval verify` fetch and the keys that `audit verify --file` and `audit prune` fetch, still goes to `--server`, so one invocation can use both. Unset or empty, `/admin/*` goes to `--server` as well, and a `404` without an error code from it (the main listener's answer to a path it does not serve) gets a second line, `hint: the server may serve its admin API on a separate listener ([admin] listen); pass --admin-server URL (or set ATTENUO_ADMIN_SERVER)`. A JSON `404` `not_found` (an unknown lease, approval or audit record) gets no hint. Goes before or after the subcommand. |
| `--tls-ca-cert PATH` | `ATTENUO_TLS_CA_CERT` | the built-in roots | A PEM file with the CA certificates to trust for the server's TLS certificate, for a server whose certificate comes from a private CA ([TLS in attenuo itself](../guides/deploying.md#tls-in-attenuo-itself)). A self-signed server certificate works too, but only one made with `basicConstraints=critical,CA:FALSE`: a plain `openssl req -x509` certificate is a CA certificate, which the CLI refuses as a server certificate ([how to make one](../guides/deploying.md#health-checks-the-image-and-the-cli)). When it is set, the CLI trusts only these certificates for `--server`, `--admin-server` and an `approval verify --jwks` URL: the public web PKI roots built into the CLI are not trusted next to them. For a JWKS on a host with a public certificate, save it to a file and pass `--jwks <file>`, which `approval verify` reads without a connection. Unset, the CLI trusts the built-in roots, as before. With neither `--server` nor `--admin-server` an `https://` URL, it has no use, and the CLI prints a warning to stderr. Goes before or after the subcommand. |
| `--tls-client-cert PATH` | `ATTENUO_TLS_CLIENT_CERT` | none | A PEM file with a TLS client certificate to present to `--server`, for an agent whose `[[agents]]` entry pins it with `tls_client_cert_sha256` or registers it in its key set with `tls_client_cert_from_jwks` ([TLS client certificates](../guides/identity-providers.md#tls-client-certificates)). Needs `--tls-client-key`, and an `https://` `--server`: with an `http://` one, a command that talks to the server stops with an error before it sends anything. Commands that send nothing to the server (`key gen`, `admin operator new`, `token inspect` without `--verify`, `policy lint`) do not check this, and print no warning about `--tls-ca-cert` either. The certificate goes only to the origin (scheme, host and port) of `--server`: never to an `--admin-server` or a `--jwks` URL on another origin, whatever path either URL has. The CLI follows no redirect, so it cannot be sent to a host named in a `Location` either. One exception: with an `https://` proxy (`HTTPS_PROXY=https://...`), the TLS connection to the proxy uses the same settings, so the proxy's certificate must chain to `--tls-ca-cert`, and the client certificate is offered to the proxy if it asks for one. With it, `token exchange` without a secret, `--client-key` or an actor token sends `client_id` (the `--client-id`, else `--actor`) and no secret, so the certificate authenticates the agent. |
| `--tls-client-key PATH` | `ATTENUO_TLS_CLIENT_KEY` | none | The certificate's private key, as an unencrypted PEM file (`PRIVATE KEY`, `EC PRIVATE KEY` or `RSA PRIVATE KEY`), and nothing else. Needs `--tls-client-cert`. |
| `--admin-token-stdin` | | off | Read the admin token from the first line of standard input. The three admin token options go before or after the subcommand. |
| `--admin-token-file PATH` | | none | Read the admin token from the first line of a file. |
| `--admin-token TOKEN` | `ATTENUO_ADMIN_TOKEN` | none | Bearer for `/admin/*`. Prefer the environment variable, stdin or a file: an argument is readable by other local users (`ps`, `/proc/<pid>/cmdline`) and lands in shell history, so the CLI prints a warning to stderr when it is used. |
| `--json` | | off | Print machine-readable JSON instead of text. Works after any subcommand. |

**Proxies.** The CLI reads `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`; of each the upper-case form wins over the lower-case one. It does not use them for a loopback host (`localhost`, an address in `127.0.0.0/8`, `[::1]`): such a server is always reached directly. That holds for `--server`, `--admin-server`, an `approval verify --jwks` URL and the MCP server of `attenuo init`. No other name is a loopback host here, since a resolver may send it elsewhere. That includes `localhost.` (with a dot at its end) and names such as `app.localhost`: they are reached as the variables say, and an `http://` URL with one gets the cleartext warning. The same goes for `0.0.0.0`, the address a server listens on for all its interfaces: write `127.0.0.1` to reach it from the same machine. For any other host, name it in `NO_PROXY` to reach it without the proxy.

The CLI reads the files of `--tls-ca-cert`, `--tls-client-cert` and `--tls-client-key` once, before it sends anything, whatever the command. It stops with exit 1 when `--tls-client-cert` comes without `--tls-client-key` (or the other way round), or when a file cannot be read, is empty, or does not hold what its option needs (for example a key that is not the certificate's). The error names the option and the path, and never quotes the file; for a path from an environment variable it names the variable instead, for example `error: cannot read ATTENUO_TLS_CA_CERT /etc/attenuo/ca.pem: No such file or directory (os error 2)`. An empty environment variable counts as unset; an empty value on the command line (`--tls-ca-cert ""`) is a usage error. A path that is not a regular file (a FIFO, a directory) is refused before it is read. The key may not be encrypted: an `ENCRYPTED PRIVATE KEY` file is refused with a message that says so. A `--tls-ca-cert` or `--tls-client-cert` file that holds a private key of any kind is refused. A connection that fails the certificate check is an error with exit 1, for example `error: could not reach the server at https://127.0.0.1:8443: error sending request for url (https://127.0.0.1:8443/healthz): client error (Connect): invalid peer certificate: UnknownIssuer`.

The MCP upstream a subcommand talks to (`call`, `tools`, `authzen eval`, `policy evaluate`, `audit tail`) is its `--upstream`, for example `github`. Those subcommands still accept the old spelling `--server <name>` after the subcommand, which is deprecated: it works as before, is hidden from `--help`, and prints a one-line warning to stderr. Giving both is an error.

## Exit status

| Status | Meaning |
| --- | --- |
| 0 | Success; for a command that asks a question (`call`, `tools`, `token inspect --verify`, `policy evaluate`, `authzen eval`, `policy test`, `policy lint`, `policy check`, `audit verify`, `approval verify`), the answer was yes; for `audit prune`, the prune committed (or was already committed with that archive), or the dry run printed its plan; for `audit compact`, the file was compacted, or the dry run passed its checks; for `store import`, the copy committed, or the dry run passed; for `store enable-tenancy`, `store enable-encryption` and `tenant import`, the store was marked or encrypted or the tenant imported, now or before, or the dry run passed. |
| 1 | An error: the server could not be reached or answered with an error, a file could not be read, a test file could not be run, or the command line could not be parsed (unknown flag, missing argument). The message goes to stderr as `error: ...`; for a command line, it is clap's usage message. `--help` and `--version` exit 0. `health` exits 1, not 2, when the server answers but is not healthy or ready. `audit verify --file --open` exits 1, not 2, when the files verify and a sealed entry in them did not open, records of a key disagree, or the key bundle or the KEK could not be used. |
| 2 | The answer was no: a denial or `APPROVAL REQUIRED`, a JSON-RPC error from `tools`, a token that fails `--verify`, a failed test case, policy errors, a broken audit chain or invalid checkpoint, audit files that do not link, an invalid approval token; for `budget refund`, nothing to refund; for `audit prune`, a refusal, nothing to prune, an archive that does not verify or does not fit the log, or a committed prune whose anchor does not match the archive; for `audit compact`, a refusal (the file was not changed); for `store import`, `store enable-tenancy`, `store enable-encryption` and `tenant import`, a refusal (nothing was written to the store). |
| 3, 4 | `audit verify`: the log holds records with members this version does not know, and nothing else is wrong (3) (see [Records of a later version](#records-of-a-later-version)). `budget refund`: already refunded (3), charge pruned (4) (see [`budget refund`](#budget-refund-id---reason-text)). `audit compact`: 3 when `VACUUM` rewrote the file and the check after it failed or could not run; restore the backup (see [`audit compact`](#audit-compact---db-path)). `store import`: 3 when the copy failed after the schema was marked; run it again; 4 when the copy's commit was not confirmed (see [`store import`](#store-import)). `store enable-tenancy`: 4 when the commit was not confirmed (see [`store enable-tenancy`](#store-enable-tenancy)). `store enable-encryption`: 4 when a commit was not confirmed (see [`store enable-encryption`](#store-enable-encryption)). `tenant import`: 3 when the import failed and was rolled back, 4 when its commit was not confirmed (see [`tenant import`](#tenant-import)). |

A refusal from a REST route reads `error: server answered <status>: <error> (<code>): <detail>`: the OAuth-style `error`, then the stable `code` in parentheses, then the server's `detail`, for example `error: server answered 400 Bad Request: invalid_grant (replayed): this credential was already used; present a fresh one`. Match on the code, which is never reworded ([Errors](http-api.md#errors)); the detail is for people. The ` (<code>)` is left out when the code is the `error` itself or the whole `detail` (`unauthorized: token_expired`), and so is `: <detail>` when there is none. A body that is not an error object is printed as it came. Control characters in any of these strings are printed escaped (`\u{1b}`), so an answer cannot drive the terminal (SR-118). The same holds for every string the text views print from an answer, together with the bidirectional and other invisible formatting characters; in a single-line field a backslash is printed doubled (`\\`), so text that spells an escape does not read as one. `--json` does not change this: an error is always this text on stderr, never JSON on stdout. The exceptions are `audit prune`, `audit compact` and `store import`, whose refusals are answers (exit 2) and print a JSON object on stdout with `--json` (see [`audit prune`](#audit-prune) and [`audit compact`](#audit-compact---db-path)).

## Secrets

Secrets are never taken from the argument list by default. That covers the admin token, the agent client secret, the delegation tokens (`--token`, `--subject-token`) and the actor token (`--actor-token`). For each, the CLI accepts, in this order of preference: the environment variable (the actor token has none), `--…-file PATH`, stdin, and (with a one-line warning on stderr) the flag itself. Stdin is `--admin-token-stdin` / `--client-secret-stdin` for the first two, and the value `-` for the tokens (`--token -`, `--subject-token -`, `--actor-token -`). A value from a file or stdin is the first line, without the line ending; for the actor token it is the whole text, without the white space around it. At most one value can come from stdin per invocation. The flag, file and stdin forms are mutually exclusive on the command line; any of them overrides the environment variable.

| Secret | Environment | File | Stdin |
| --- | --- | --- | --- |
| Admin token | `ATTENUO_ADMIN_TOKEN` | `--admin-token-file` | `--admin-token-stdin` |
| Client secret | `ATTENUO_CLIENT_SECRET` | `--client-secret-file` | `--client-secret-stdin` |
| Delegation token (`call`, `tools`, `authzen eval`, `authzen search`) | `ATTENUO_TOKEN` | `--token-file` | `--token -` |
| Parent token, or the IdP credential at hop 0 (`token exchange`) | `ATTENUO_TOKEN` | `--subject-token-file` | `--subject-token -` |
| Actor token (`token exchange`) | none | `--actor-token-file` | `--actor-token -` |
| The token to show or check (`token inspect`, `approval verify`) | none | none | `-` in place of the token |

```sh
export ATTENUO_ADMIN_TOKEN=$(cat /run/secrets/attenuo-admin)
printf '%s\n' "$CODER_SECRET" | ATTENUO_TOKEN="$ROOT" attenuo token exchange --actor coder --client-secret-stdin --cap github:read_file
attenuo --admin-token-file /run/secrets/attenuo-admin lease show "$LEASE"
printf '%s\n' "$CODER" | attenuo call --token - --upstream github --tool read_file --arg repo=acme/api
```

`token inspect` and `approval verify` take the token as their argument. A literal one prints the same kind of warning, so pass `-`, which reads the whole of stdin:

```sh
printf '%s\n' "$CODER" | attenuo token inspect - --verify
```

## Argument forms

- `--cap server:tool` is a capability. Globs are allowed. Repeat the flag, or comma-separate plain values. A value that starts with `{` is a full capability as JSON, which can carry constraints and run `limits` (`{"server":"banking","tool":"send_money","limits":{"calls":1,"sum":{"arg":"amount","max":100}}}`). Commands that print capabilities show limits after the constraints: `banking:send_money [calls <= 1, sum(amount) <= 100]`. `distinct` and a derived value work the same way: `--cap '{"server":"web","tool":"get_webpage","limits":{"distinct":{"arg":"url","derive":"host","max":2}}}'` prints as `web:get_webpage [distinct url#host <= 2]`. A limit kind or derivation the CLI does not know is refused before anything is sent. Constraints use the same JSON form as in a token, `{"op": ..., "value": ...}`; there is no separate flag for constraints. A `range` bounds an integer argument, both ends inclusive, either end optional: `--cap '{"server":"banking","tool":"send_money","constraints":{"amount":{"op":"range","value":{"min":0,"max":2000}}}}'` prints as `banking:send_money {0 <= amount <= 2000}` (`amount <= 2000` or `amount >= 0` with one bound). A range with no bound, `min` greater than `max`, a non-integer bound or a member other than `min` and `max` is refused before anything is sent. On exchange the child's range must sit inside the parent's, or the server answers `invalid_scope` (`exchange_widening`). A `path_prefix` holds a file path compared by `/` segment: `--cap '{"server":"fs","tool":"read_file","constraints":{"path":{"op":"path_prefix","value":"/workspace/"}}}'` prints as `fs:read_file {path is a path under "/workspace/"}`; a path with a `.` or `..` segment, `//`, a backslash, a control character or `%2e`, `%2f` or `%5c` is refused before anything is sent. `token root` and `token exchange` print `warning: ...` on stderr for a `prefix` on an argument that looks like a file path, and send the request anyway ([`prefix` or `path_prefix`](../concepts/capabilities-and-attenuation.md#prefixes-of-strings-and-of-paths)).
- `--arg key=value` sets a string argument. `--arg key:=json` sets any JSON value, such as a number or an object.
- `--attr key=value` follows the same rule for user attributes.

## Commands

### `init --upstream NAME=URL`

Write a working starter configuration for one MCP server. It is the quickest way from an installed binary to a proxied call, and it is for trying attenuo on one machine: the configuration listens on loopback and turns on the development root mint.

```text
attenuo init --upstream github=http://127.0.0.1:3001/mcp --dir ~/attenuo-try
```

It asks the MCP server for its tools (`initialize`, then every page of `tools/list`; no tool is called) and writes three files into `--dir` (default: the current directory; created when missing), plus an empty `data/` directory (mode 0700) for the issuer key and the audit log:

| File | Mode | What it holds |
| --- | --- | --- |
| `attenuo.toml` | 0600 | The server configuration: the upstream, a fresh admin token, the agent `coder` (the SHA-256 of its client secret), a root grant for the agent `planner` over `NAME:*`, and every tool in `[policy.catalog]`. |
| `policy.cedar` | 0644 | A starter policy: tools marked `readonly` in the catalog are permitted, chains deeper than 3 are forbidden, and each other tool has a commented-out permit to fill in. As written, no tool is marked `readonly`, so every call is denied until you allow it. |
| `attenuo.env` | 0600 | `ATTENUO_SERVER`, `ATTENUO_ADMIN_TOKEN` and `ATTENUO_CLIENT_SECRET` as `export` lines, to load with `. ./attenuo.env`. |

No secret is printed. The command ends with the next commands to run: start `attenuo-server`, mint a root token, exchange it for `coder`, list the tools and call one.

What it takes from the MCP server, which is the thing being guarded and so is not trusted further than this:

- A tool whose name breaks the naming rules (`[A-Za-z0-9_.-]`) cannot be called through the proxy. It is left out and named in the output.
- `annotations.readOnlyHint == true` is only reported: the output lists the tools the server says only read, and nothing is permitted because of it. It is the server's own claim, and a server that lies about it would otherwise get its tools allowed. With `--trust-readonly-hints` you accept the claim: those tools are marked `readonly` in the catalog, and the starter policy permits them. A tool that claims to be both read-only and destructive is never marked read-only.
- `annotations.destructiveHint == true` marks the tool `sensitive`.
- Arguments of type `string`, `integer` and `boolean` in the tool's `inputSchema` become catalog `inputs` (`string`, `long`, `bool`) so a policy can test them; other types and names that are not plain identifiers are left out (at most 64 per tool).
- Descriptions and every other text from the server are written nowhere.

Options:

- `--upstream NAME=URL` (required): the name the MCP server gets in attenuo and its Streamable HTTP URL (`http://` or `https://`, no user name, password or fragment). When it is `http://` to a host that is not loopback, `init` prints a warning to stderr before it asks for the tools, because the list the catalog is written from then crosses the network in cleartext.
- `--dir DIR`: where the files go.
- `--listen ADDR`: the address the attenuo server will listen on, `127.0.0.1:8080` by default. Must be loopback, because the server refuses the development root mint elsewhere, and must name a port (not 0).
- `--no-discover`: do not contact the MCP server. The catalog is left empty with an example entry in a comment, so every call is denied (`tool_not_in_catalog`) until you list the tools. Use it for a server that needs credentials (discovery sends none) or is not running.
- `--trust-readonly-hints`: see above. Cannot be combined with `--no-discover`.
- `--force`: replace the three files when they exist, with new secrets. Without it the command refuses, before it contacts the MCP server, when any of the three exists, and changes nothing.

Each file is written in full under a temporary name and then moved into place, so a failure part-way leaves no half-written file. A symbolic link at one of the three names counts as an existing file: without `--force` it is refused, and with `--force` the link itself is replaced and the file it points to is not touched. A `data/` directory that is already there is left as it is, its mode too. The upstream name `attenuo` is refused, because the server's own audit records use it.

Limits: at most 2,000 tools over at most 200 pages, each answer at most 16 MB and all of them together at most 48 MB, a 30 s timeout per request, and no redirect is followed. Exit status 1 with a message when the MCP server cannot be reached, answers with an HTTP or JSON-RPC error, or does not answer as an MCP server; nothing is written then. Tested in `crates/attenuo-cli/tests/init.rs`, where a real attenuo server loads the files as written and proxies the calls: all denied by default, and one allowed and two denied with `--trust-readonly-hints`.

### `health`

Check that the server is up: `GET /healthz`, or with `--ready`, `GET /readyz` ([health and readiness](../guides/deploying.md#health-and-readiness)). Needs no token. Prints `ok (attenuo-server <version>)` or `ready {...checks...}` and exits 0; exits 1 with `error: ...` on stderr when the server cannot be reached within the timeout, answers another status (for `/readyz`, the message names the failing check), or answers 200 with a body that is not attenuo's (another service on the port). It never exits 2, because Docker reserves that status for health checks. The release image's `HEALTHCHECK` is `attenuo --server http://127.0.0.1:8080 health`. Point it at the main listener: the admin listener (`[admin] listen`) has no `/healthz`.

| Option | Default | Meaning |
| --- | --- | --- |
| `--ready` | off | Ask `/readyz` (audit log and lease store answer, the last audit append succeeded) instead of `/healthz`. |
| `--timeout SECS` | `5` | Give up after this many seconds (1 to 300), connecting and answering together. |

```sh
attenuo --server http://127.0.0.1:8080 health            # liveness
attenuo --server http://127.0.0.1:8080 health --ready    # readiness, for a load balancer or readinessProbe
# A server with [server.tls] and a certificate from a private CA:
attenuo --server https://127.0.0.1:8443 --tls-ca-cert /etc/attenuo/tls/ca.pem health
```

### `token root`

Mint a root (hop 0) token. This uses the development endpoint, so it needs the admin token and `[dev] allow_root_mint = true` on the server. Without the setting the route does not exist, and the `404` gets a line `hint: POST /admin/root-token exists only when the server's config sets [dev] allow_root_mint = true (development only); ...`. For a root token from a user's IdP credential, use `token exchange --subject-token-type id-token` instead ([Hop 0](#hop-0-from-an-id-token)).

| Option | Meaning |
| --- | --- |
| `--subject` | The user the agent acts for. Required. |
| `--issuer` | Issuer of the user's identity. Default `https://idp.example`. |
| `--agent` | The root agent. Required. |
| `--cap` | Capability to request. Omit to take the `[[root_grants]]` ceiling. With `[[root_grants]]` set, two `--cap` under one limited capability of the entry are refused (`invalid_scope` / `limit_split_at_root`): ask for one capability with a `one_of` instead. |
| `--ttl-seconds` | Requested lifetime, at most the server's `[issuer] max_ttl_seconds`. |
| `--attr` | User attribute. Repeatable. |
| `--may-act <AGENT>` | Only this agent may exchange the root token (RFC 8693 `may_act`). Repeatable, or comma-separated. Must be within the `[[root_grants]]` entry's `may_act` when it has one. Without it and without `--no-delegation` the grant's `may_act` applies; when the grant has none, or the server has no `[[root_grants]]`, the root token has no `may_act`, so any authenticated agent may exchange it. Values that are all empty are refused. |
| `--no-delegation` | Send `may_act: []`: no agent may exchange the root token. An empty list is within any grant's `may_act`. Cannot be combined with `--may-act`. |
| `--dpop-key PATH` | Bind the root token to this DPoP key (a private JWK from `key gen --dpop`). |
| `--print token\|lease` | Print only that value, for scripts. |

### `token exchange`

RFC 8693 exchange: delegate a subset of a token's capabilities to a sub-agent. With `--subject-token-type id-token` or `id-jag` it is hop 0 instead: an agent trades a user's credential from an `[[idps]]` issuer for a root token (see [Hop 0](#hop-0-from-an-id-token)).

| Option | Meaning |
| --- | --- |
| `--subject-token-file PATH` | Read the parent token (at hop 0, the IdP credential) from the first line of a file. |
| `--subject-token <JWT\|->` (`ATTENUO_TOKEN`) | The parent token (at hop 0, the IdP credential); `-` reads it from stdin. One of the flag, the file or `ATTENUO_TOKEN` is required. The flag with a literal token prints a warning. |
| `--subject-token-type jwt\|id-token\|id-jag` | What the subject token is, sent as `subject_token_type`. `jwt` (the default, `urn:ietf:params:oauth:token-type:jwt`): an attenuo token, exchanged from hop n to hop n+1. `id-token` (`...:id_token`, an OIDC ID token) or `id-jag` (`...:id-jag`, an ID-JAG): hop 0. |
| `--actor` | The sub-agent that will hold the new token; at hop 0, the agent presenting the credential. Required. |
| `--client-secret-stdin` | Read the agent's client secret from the first line of standard input. |
| `--client-secret-file PATH` | Read it from the first line of a file. |
| `--client-secret` (`ATTENUO_CLIENT_SECRET`) | The agent's client secret, required when the server has `require_actor_auth` (the default). Prefer the environment variable, stdin or a file; the flag prints a warning. |
| `--client-id` | Client id to authenticate with. Defaults to `--actor`. |
| `--client-key PATH` | Authenticate with `private_key_jwt` (RFC 7523) instead of a secret, for an agent whose `[[agents]]` entry has `jwks` or `jwks_url`: sign a client assertion with this private JWK (Ed25519 or P-256, as `key gen --client` writes). The assertion's `iss` and `sub` are the client id, its `kid` the file's, its `jti` fresh, and it lives one minute. Cannot be combined with the `--client-secret` forms; `ATTENUO_CLIENT_SECRET` is then ignored. |
| `--client-assertion-audience ISSUER` | The assertion's `aud`, which must be the server's `[issuer] issuer`. Defaults to the subject token's `iss`; required at hop 0, where the subject token's `iss` is the IdP's. Needs `--client-key`. |
| `--cap` | Capability to hand over. Required, repeatable. Must be covered by the parent; at hop 0, by the `[[root_grants]]` entry, and two `--cap` under one limited capability of the entry are refused (`invalid_scope` / `limit_split_at_root`): ask for one capability with a `one_of` instead. |
| `--ttl-seconds` | Requested lifetime, clamped to the parent's expiry; at hop 0, to the credential's and to the server's `[issuer] max_ttl_seconds`. |
| `--resource URL` (`ATTENUO_RESOURCE`) | Bind the new token to this MCP endpoint (RFC 8707 `resource`), so that the proxy refuses it at every other one ([resource indicators](#resource-indicators)). Repeatable. Without the flag, the words of `ATTENUO_RESOURCE`, separated by spaces, are used when it is set and not empty. |
| `--actor-token <JWT\|->` | Authenticate `--actor` with an RFC 8693 actor token, such as a SPIFFE JWT-SVID from an `[[actor_trust]]` issuer, instead of a client secret. `-` reads it from stdin. Each token works for one exchange. The flag with a literal token prints a warning. |
| `--actor-token-file <PATH>` | Read the actor token from a file, for example the JWT-SVID a SPIFFE helper writes. Cannot be combined with `--actor-token`. |
| `--may-act <AGENT>` | Only this agent may exchange the new token (RFC 8693 `may_act`). Repeatable, or comma-separated. Without it and without `--no-delegation` the new token has no `may_act`, so any authenticated agent may exchange it; it does not inherit the parent's list. Values that are all empty are refused. |
| `--no-delegation` | Send `may_act: []`: no agent may exchange the new token. Cannot be combined with `--may-act`. |
| `--dpop-key PATH` | Bind the new token to this DPoP key. Required when the parent is bound. When the parent is bound to the same key, the proof also covers the parent. At hop 0, required for an ID-JAG with a `cnf` key, which must be this key. |
| `--subject-token-dpop-file PATH` | The parent holder's sign-off (`subject_token_dpop`), made with `token sign-off` for this exchange's `--dpop-key` and `--actor`. Required when the parent is bound to a key other than `--dpop-key`. Refused at hop 0. |
| `--subject-dpop-key PATH` | Instead of `--subject-token-dpop-file`, when this process may hold the parent's key too: the sign-off is made here. Cannot be combined with `--subject-token-dpop-file`. Refused at hop 0. |
| `--print token\|lease` | Print only that value. |

```sh
ATTENUO_TOKEN="$PARENT" attenuo token exchange --actor coder \
  --cap github:read_file --actor-token-file /run/spiffe/coder.jwt --may-act reviewer
```

An agent pinned by its TLS client certificate passes the global `--tls-client-cert` and `--tls-client-key` and no secret. The CLI then sends `client_id` with no secret, and the certificate authenticates it ([TLS client certificates](../guides/identity-providers.md#tls-client-certificates)):

```sh
ATTENUO_TOKEN="$PARENT" attenuo --server https://attenuo.example.com:8443 \
  --tls-ca-cert server-ca.pem --tls-client-cert coder-client.crt --tls-client-key coder-client.key \
  token exchange --actor coder --cap github:read_file
```

With an actor token, the CLI sends no `client_id` (the certificate would then count too; see the guide).

#### Hop 0 from an ID token

With `--subject-token-type id-token` the subject token is a user's OIDC ID token, and the request is the hop-0 exchange of [Identity providers](../guides/identity-providers.md): `subject_token_type` `urn:ietf:params:oauth:token-type:id_token`, the capabilities as `authorization_details`, and the agent's credentials. The answer is a root token for the user and `--actor`. `--subject-token-type id-jag` sends an ID-JAG the same way (`...:id-jag`, as a token exchange; the CLI does not send the `jwt-bearer` grant). The server's rules for hop 0 apply: the agent always authenticates (client secret, `--client-key` or `--actor-token`), `--cap` must be within its `[[root_grants]]` entry (and, for an ID-JAG under `[idps.id_jag_ceiling]`, within what its claims leave of it), two `--cap` may not fall under one limited capability of the entry (`invalid_scope` / `limit_split_at_root`), a `--cap` under limited capabilities whose limits one capability cannot carry together is refused (`invalid_scope` / `limit_conflict_at_root`), the entry's `credentials` must list the credential's kind (`invalid_grant` / `credential_type_not_accepted`), `--may-act` and `--no-delegation` within the entry's `may_act`, and each credential mints one root token (a second use is `invalid_grant` / `replayed`). The sign-off flags are refused before anything is sent, since there is no parent token, and so is `--client-key` without `--client-assertion-audience`.

```sh
printf '%s\n' "$PLANNER_SECRET" | ATTENUO_TOKEN="$ID_TOKEN" attenuo token exchange \
  --subject-token-type id-token --actor planner --client-secret-stdin \
  --cap '{"server":"github","tool":"get_file_contents","constraints":{"repo":{"op":"prefix","value":"acme/"}}}'
```

A refused exchange that the server audited (its subject token verified) prints the record id under the error, as `decision <id>`, for `audit show --id`:

```text
error: server answered 400 Bad Request: invalid_request (actor_not_permitted): agent `reviewer` is not permitted to act on this token (may_act)
decision 6c65098c-383f-4119-8c0f-95ce3a384bdc
```

#### Resource indicators

`--resource` binds the new token to MCP endpoints ([ADR-0032](../decisions/0032-resource-indicators.md)). Each value is the URL of one endpoint exactly as its Protected Resource Metadata names it in `resource`: `[server] public_url` followed by `/mcp/<name>`, byte for byte, with no trailing `/`. Read it with `curl <public_url>/.well-known/oauth-protected-resource/mcp/<name>`. At hop 0 the root token is bound to those endpoints; in an exchange the child may keep or narrow its parent's, never add one. Without `--resource` and `ATTENUO_RESOURCE`, nothing is sent: a root token is bound to no endpoint, and a child keeps its parent's. An `ATTENUO_RESOURCE` that is not UTF-8 is an error, not ignored. The text output adds a `resources` line for a bound token (read from the token, without checking its signature).

```sh
ATTENUO_TOKEN="$PARENT" attenuo token exchange --actor coder \
  --cap github:read_file --resource https://attenuo.example.com/mcp/github
```

Before anything is sent, the CLI refuses a value that can never be an endpoint's URL: empty, over 2,048 bytes, with a space, a control character or a byte that is not ASCII, without `http://` or `https://`, or with a fragment; and more than 64 values. The server checks the rest. Its refusals are `400 invalid_target` with the reason in parentheses and a hint under it:

```text
error: server answered 400 Bad Request: invalid_target (resource_unavailable): ...
hint: this server binds no token to an MCP endpoint ([token] resource_indicators = "off", or OAuth discovery is off, so its endpoints have no canonical URL). Leave out --resource, and unset ATTENUO_RESOURCE
```

| Reason | What to change |
| --- | --- |
| `resource_unavailable` | The server binds no token: `[token] resource_indicators = "off"`, or OAuth discovery is off. Leave out `--resource` and unset `ATTENUO_RESOURCE`. |
| `resource_unknown` | Not the URL of an endpoint of this server, byte for byte. Copy it from the endpoint's metadata. |
| `resource_without_capability` | The new token would hold no `--cap` for that endpoint's server. |
| `resource_exceeds_parent` | The parent is bound to fewer endpoints (`token inspect` shows them). Audited, so the error names its record. |

`ATTENUO_RESOURCE` is how `connect --resource` hands the endpoint to its token command. It is read by `token exchange` only, not by `token root`, whose development endpoint takes no `resource`.

### `token sign-off`

Made by the holder of a bound parent token, to consent to one exchange that binds the child to another key. Prints a proof by `--dpop-key` (the parent's key) for `POST` to the server's `/token`, with `ath` of the parent token and the claims `child_jkt` and `child_actor`; with `--json`, `{"subject_token_dpop": ...}`. The server accepts it only for an exchange whose `DPoP` key and `actor` are the ones it names, within `[token] dpop_max_age_seconds`, once. A sign-off made before a server restart is refused after it (`invalid_dpop_proof`, the restart fence of [binding tokens to keys](../guides/binding-tokens-to-keys.md#limits)): make a new one. Hand it to the sub-agent, which passes it with `token exchange --subject-token-dpop-file`; the parent's key stays with the parent.

| Option | Meaning |
| --- | --- |
| `--subject-token <JWT\|->` / `--subject-token-file PATH` | The parent token. Defaults to `ATTENUO_TOKEN`. |
| `--dpop-key PATH` | The key the parent token is bound to. Required; refused if it is not that key. |
| `--child-jkt JKT` | Thumbprint of the sub-agent's key (`key gen --dpop` prints it). Required. |
| `--actor AGENT` | The sub-agent that will make the exchange. Required. |

```sh
ATTENUO_TOKEN="$ROOT" attenuo token sign-off --dpop-key assistant.jwk \
  --child-jkt "$CODER_JKT" --actor coder > sign-off.txt
```

### `key gen --dpop <PATH>`

Write a new Ed25519 DPoP key (RFC 9449) to `PATH` as a private JWK, mode 0600, and print its thumbprint (`jkt`, what a bound token's `cnf.jkt` will be). An existing file is never overwritten (exit code 1). Pass the file to the command that uses the key (`token root --dpop-key`, `token exchange --dpop-key`, `call --dpop-key`); the Python and TypeScript SDKs read the same format. See [Binding tokens to keys](../guides/binding-tokens-to-keys.md).

```console
$ attenuo key gen --dpop coder.jwk
wrote DPoP key coder.jwk (EdDSA)
jkt  4MMDxQj9pafXPrWH6dxBeoSk2DpHFpEZvXvsmr6JibU
```

### `key gen --client <PATH> [--kid KID]`

Write a new Ed25519 client key for `private_key_jwt` (RFC 7523) to `PATH` as a private JWK, mode 0600, and print the `jwks` line, with only its public half, to paste into the agent's `[[agents]]` entry (or a PEP's `[[peps]]` entry). The `kid` is `--kid`, or the key's RFC 7638 thumbprint. An existing file is never overwritten (exit code 1). Pass the file to `token exchange --client-key`; the SDKs read the same format. With `--json`: `{path, kid, alg, jwk}`. To rotate, generate a key with a new `kid`, add it to the entry's `jwks` next to the old one, run [`admin agent reload`](#admin-agent-reload) (or restart), move the agent over, then remove the old key and reload again ([config](config.md#agents)).

```console
$ attenuo key gen --client coder-client.jwk --kid coder-2026-11
wrote client key coder-client.jwk (EdDSA, kid coder-2026-11)
add to the agent's [[agents]] (or the PEP's [[peps]]) entry:
jwks = '''{"keys":[{"kty":"OKP","crv":"Ed25519","x":"…","kid":"coder-2026-11","alg":"EdDSA","use":"sig"}]}'''
```

### `admin operator new --name <NAME> --role <ROLE>` / `admin operator hash`

Make the credential of a named admin operator ([ADR-0016](../decisions/0016-admin-operators.md)). Offline: nothing is written to disk and nothing is sent to a server.

`admin operator new` generates a token from 32 random bytes (base64url, 43 characters) and prints it once on stdout, then a blank line, then the `[[admin.operators]]` entry for the server's config, which holds only the token's SHA-256. A two-line reminder goes to stderr. `--role` is `viewer`, `operator` or `admin` ([roles](config.md#admin)). `--name` is `[a-z0-9_-]{1,64}` and not `admin`; a name the server would refuse is refused here (exit code 1, nothing on stdout). `--expires-in <DURATION>` (a whole number and a unit, `s`, `m`, `h` or `d`: `90d`, `12h`; at most `3650d`) or `--expires-at <RFC3339>` (a time with an offset, in the future), not both, adds `expires_at` to the entry: from then on the server answers the token 401 `admin_credential_expired`. With `--json`, stdout is one object with `name`, `role`, `token`, `token_sha256`, `expires_at` (`null` without an expiry) and `toml` (the entry). Hand the token to the operator over a secure channel, add the entry to the config file and run [`admin operator reload`](#admin-operator-reload) (or restart the server).

```console
$ attenuo admin operator new --name alice --role operator
q3J0bXk1Wm5hZ2FvN2dLc2l0bU9lQk1HWWJ0QkxzRmc

[[admin.operators]]
name = "alice"
token_sha256 = "42a700cb2073e31b8140cd98dee7d52ab967d8331ede74514a895d9e41c5163f"
role = "operator"
The token above is shown once and is stored nowhere: give it to `alice` over a secure channel.
Add the [[admin.operators]] entry to the server's config file, then run `attenuo admin operator reload` (or restart the server).
```

```console
$ attenuo admin operator new --name contractor --role viewer --expires-in 30d
…
[[admin.operators]]
name = "contractor"
token_sha256 = "…"
role = "viewer"
expires_at = "2026-12-13T09:00:00Z"
```

`admin operator hash` reads a token from the first line of stdin and prints its `token_sha256` (`{"token_sha256": ...}` with `--json`), for a token made some other way. It cannot be combined with `--admin-token-stdin`.

```sh
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' | tee alice.token | attenuo admin operator hash
```

The operator then uses the token like any admin token (`ATTENUO_ADMIN_TOKEN`, `--admin-token-file`, `--admin-token-stdin`); a command whose route the operator's role does not reach exits 1 with `admin_role_insufficient`.

### `admin operator reload`

Ask the server to re-read `[[admin.operators]]` from the config file it was started with and put them in force without a restart (`POST /admin/operators/reload`, role `admin`). Prints the operators added, removed and changed (role, token or expiry), by name; `--json` prints the server's answer. With [`[admin_ui.scim]`](config.md#adminuiscimtokens) in the running server, the identity provider's tokens are read in the same step, and a last line `console_scim_tokens:` says `changed`, `unchanged` or `restart_needed` (the file has no `[admin_ui.scim]`, so the tokens in force stay). Nothing else is re-read: `[admin] token` and the rest of the file are not reloaded. Use it to add an operator, to withdraw a leaked token (remove its entry, or give it an `expires_at` in the past, then reload), or to change a role.

```console
$ attenuo admin operator reload
reloaded operators: 1 added, 1 removed, 1 changed
  added    alice
  removed  bob
  changed  carol
```

A refusal exits 1 with the server's code, and the operators in force stay as they were: `operators_invalid` (the file is not TOML, or an entry breaks a [startup rule](config.md#adminoperators)), `operators_no_admin` (the new list would leave no unexpired credential with role `admin`, and there is no `[admin] token`), `reload_unavailable` (the server was not started from a config file), `config_unreadable` (the file cannot be read, or not within 10 s), or `admin_role_insufficient` (the token's role is below `admin`).

### `admin agent reload`

Ask the server to re-read `[[agents]]` and `[[peps]]` from the config file it was started with and put them in force without a restart (`POST /admin/agents/reload`, role `admin`). Prints, for each list, how many entries are in force and the ids added, removed and changed (secret or keys), then the other sections of the file that differ from the running config and need a restart; `--json` prints the server's answer. Use it to add an agent or a PEP, to rotate a secret or a key, or to remove a credential.

| Option | Meaning |
| --- | --- |
| `--allow-empty` | Accept a file that leaves `[[agents]]` or `[[peps]]` empty while the server has entries in force. Without it the reload is refused (`agents_reload_empties`): an empty or cut-off file reads that way. |
| `--allow-mismatch` | Accept a file whose `[issuer]` (its key files aside) or `[audit]` differs from the running config. Without it the reload is refused (`config_file_mismatch`): such a file may be another server's. Only the lists are applied either way. |

```console
$ attenuo admin agent reload
agents: 3 in force, 1 added, 1 removed, 1 changed
peps: 1 in force, 0 added, 0 removed, 0 changed
  added    agent tester
  removed  agent coder
  changed  agent reviewer
```

Warnings go to stderr, one `warning:` line each, in text and `--json` mode alike, and the exit status stays 0: the startup warnings the new lists raise, a removed agent that can still get new tokens another way (see below), and the lists that the file's own settings would refuse after a restart.

Removing an agent stops it authenticating with its secret or key. It does not always stop new tokens: with `[token] require_actor_auth = false` an exchange can still name it as the actor, and an `[[actor_trust]]` entry that maps a workload to its id still lets it in with an actor token (removing that takes a restart). The reload warns about both. Tokens already issued are not revoked either: revoke them with [`lease revoke`](#lease-revoke-id---reason-text). To contain a compromised agent, remove it, reload, and revoke its leases.

A refusal exits 1 with the server's code, and the lists in force stay as they were: `agents_invalid` (the file does not parse, the files its lists name are not read within 20 s, or a list breaks a [startup rule](config.md#agents)), `agents_reload_empties` and `config_file_mismatch` (above), `reload_unavailable` (the server was not started from a config file), `config_unreadable` (the file cannot be read, or not within 10 s), or `admin_role_insufficient` (the token's role is below `admin`).

### `admin key reload`

Ask the server to rotate its token signing key without a restart (`POST /admin/keys/reload`, role `admin`). The server re-reads its config file, takes from it only the keys of `[issuer]` (`private_key_pem_path` or the section of an external signer, `previous_key_paths`, `previous_audit_key_paths` and `dropped_audit_kids`, see [keys reload](http-api.md#keys-reload)), reads the key files they name, and puts the new signing key and verifying keys in force at once. Prints the signing key id before and after, the key ids added to and removed from the verifying set, the key ids that are for the audit log only and verify no token (when a key is or was such a key), the key that now signs audit checkpoints, and the sections of the file that differ from the running config and need a restart; `--json` prints the server's answer. Only key ids are printed, never a key. The steps of a rotation are in [Deploying](../guides/deploying.md#key-rotation).

| Option | Meaning |
| --- | --- |
| `--allow-drop-current` | Accept a new signing key while the current one is not in `previous_key_paths`. Every token the current key signed stops verifying at once. Without it the reload is refused (`keys_reload_drops_current`). Use it after a key compromise. It needs `--allow-drop-audit-key` too, since the current key is the one that signs the audit log, unless the key's public file is in `previous_audit_key_paths` or `[issuer] dropped_audit_kids` lists the key. |
| `--allow-drop-audit-key` | Accept verifying keys that leave out a key that signed audit checkpoints or anchors the log still holds, or the key that signs them now. `attenuo audit verify` then reports those as signed by an unknown key and exits 2 ([what to do then](config.md#audit-verify-after-a-key-was-dropped)). Without it the reload is refused (`keys_reload_drops_audit_key`). A key listed in [`[issuer] dropped_audit_kids`](config.md#a-start-with-another-signing-key) does not need it. |
| `--allow-mismatch` | Accept a file whose `[issuer]` (its key files aside) or `[audit]` differs from the running config. Without it the reload is refused (`config_file_mismatch`): such a file may be another server's. Only the keys are applied either way. |
| `--withdraw-delegated-keys` | First withdraw every [delegated token key](http-api.md#withdrawing-the-delegated-token-keys) of the server, for when somebody else may know the private half of one. Every token they signed stops verifying at once. It needs neither the config file nor the key service. No setting turns delegated keys on yet. |

```console
$ attenuo admin key reload
signing key: 9gqQK0TiSahsP4OxT1Gk2g -> mQ3lMQcsS6m-yZ-a9pD1yQ
verifying keys: 2 in force, 1 added, 0 removed
  added    mQ3lMQcsS6m-yZ-a9pD1yQ
audit checkpoints signed by: mQ3lMQcsS6m-yZ-a9pD1yQ
```

With `--withdraw-delegated-keys` the lines `delegated token keys withdrawn: <count>` and `  withdrawn <kid>` come first, and a last line `tokens signed by: <kid>` names the new delegated key, or says that there is none yet. When the reload after the withdrawal is refused, that report is printed all the same, since the withdrawal was made, and the command exits 1 with `error: the delegated token keys were withdrawn, and the keys reload after it was refused (<code>): <detail>`. When the withdrawal itself was not made, it exits 1 with `delegated_keys_not_withdrawn`: run it again until it goes through.

Warnings go to stderr, one `warning:` line each, with `--json` too, and the exit status stays 0. A line `warning: still keyed by the startup key (restart to re-key)` names the DPoP nonces and the subject digests, when they are on: they keep the key the server started with until a restart.

A refusal exits 1 with the server's code, and the keys in force stay as they were: `keys_config_invalid` (the file does not parse, or sets no `private_key_pem_path`), `key_file_unreadable` (or not read within 10 s), `key_file_invalid` (not a regular file, over 64 KiB, or not an Ed25519 key of the kind wanted), `key_duplicate` (a key in two files), `key_file_delegated` (a retired key was a delegated token key), `keys_reload_drops_current`, `keys_reload_drops_audit_key` and `config_file_mismatch` (above), `reload_unavailable` (the server was not started from a config file), `config_unreadable` (the file cannot be read, or not within 10 s), or `admin_role_insufficient` (the token's role is below `admin`).

### `admin tls reload`

Ask the server to put a renewed TLS certificate in force without a restart (`POST /admin/tls/reload`, role `admin`). The server reads the `[server.tls]`, `[admin_ui.tls]` and `[admin_ui.scim.tls]` certificate and key files again, from the paths it was started with, and uses them for new connections. With `[admin_ui.tls]` the console's three lines follow, each starting with `console`. With `[admin_ui.scim.tls]` three more start with `scim`. Open connections keep the old certificate. Prints the SHA-256 of the certificate before and after, its validity dates and the length of its chain; `--json` prints the server's answer. No key and no file content is printed. The steps are in [Deploying](../guides/deploying.md#renewing-the-certificate).

```console
$ attenuo admin tls reload
certificate (sha256): 5f1c...e2a0 -> 9b07...41cd
valid from 2026-11-25T00:00:00Z until 2027-02-23T00:00:00Z
chain: 2 certificate(s); new connections use it, open ones keep the old one
```

A refusal exits 1 with the server's code, and the certificate in force keeps serving: `tls_file_unreadable`, `tls_file_invalid`, `tls_key_mismatch`, `tls_certificate_expired` or `tls_certificate_not_yet_valid` ([TLS certificate reload](http-api.md#tls-certificate-reload)), `reload_unavailable` (the server has neither `[server.tls]` nor `[admin_ui.tls]`), or `admin_role_insufficient` (the token's role is below `admin`).

### `token inspect <JWT>`

Decode a token and show its delegation chain as a tree. Use `-` to read the token from stdin; a token on the command line prints a warning ([Secrets](#secrets)).

| Option | Meaning |
| --- | --- |
| `--verify` | Fetch the server JWKS and verify signature, issuer, audience and chain. |
| `--issuer` | With `--verify`: expected issuer. Default: the token's own. |
| `--audience` | With `--verify`: expected audience. Default: the token's own. |

The text output has a `may_act` line saying who may exchange the token next: `may_act (absent): any authenticated agent may exchange this token`, `may_act []: no agent may exchange this token`, or `may_act coder, reviewer: only these agents may exchange this token` (agent ids with control characters escaped). With `--verify` it is read from the verified claims, which the signature covers. For a bound token the text output adds `bound to DPoP key jkt <thumbprint>`. A key line follows `iss`/`aud`/`jti`: `kid <kid>` is the key that signed the token (the JWT header) and `ou_kid <kid>` the key that made the originating-user signature at the root; each is shown only when present. They differ for a token exchanged after a key rotation from a root minted before it. The `--json` output has both already, in `header.kid` and `claims.ou_kid`.

### `call`

Call a tool through the proxy (`tools/call`).

| Option | Meaning |
| --- | --- |
| `--token <JWT\|->` (`ATTENUO_TOKEN`) | Delegation token; `-` reads it from stdin. One of the flag, `--token-file` or `ATTENUO_TOKEN` is required. The flag with a literal token prints a warning. |
| `--token-file PATH` | Read the delegation token from the first line of a file. |
| `--dpop-key PATH` (`ATTENUO_DPOP_KEY`) | The DPoP key the token is bound to. Every request then carries a proof and `Authorization: DPoP`. Against a server with `[token] dpop_nonce = "required"` the CLI keeps the `DPoP-Nonce` the server sent, puts it in the proof, and sends a request once more when the server answers `use_dpop_nonce` (RFC 9449 §8); nonces are never printed or logged. Also on `tools`, `authzen eval` and `authzen search`, and on `token root` and `token exchange`. |
| `--upstream` | MCP upstream name. Required. (`--server` after `call` is a deprecated spelling.) |
| `--tool` | Tool name. Required. |
| `--arg` | Tool argument. Repeatable. |

The text output prints the tool's text content with its line breaks and tabs, and every other control character escaped (`\u{1b}`, `\r`): the result, an error message and the fields of a denial come from the server or the upstream MCP server, and must not drive the terminal (SR-118). Content that is not text, and an error code that is not a number, are printed as JSON with `DEL`, the C1 controls and the invisible formatting characters written as `\uXXXX`. Only the answer under the call's own id counts (`1`, or `1.0`; not `true` or `"1"`), or an error with a null or missing id: an answer an MCP server sends under another id is passed over, as the SDKs do. `--json` prints the answer as JSON, escaped the same way.

A call that needs an approval prints `APPROVAL REQUIRED` followed by the approval id, its expiry, the call hash and the decision id, and exits 2, like a denial. Once the approval is granted, run the identical command again: it is allowed once.

### `tools`

List the tools the token may see (`tools/list`). Takes `--token` (or `--token-file`, or `ATTENUO_TOKEN`) and `--upstream` (`--server` after `tools` is a deprecated spelling), and `--dpop-key PATH` (`ATTENUO_DPOP_KEY`) for a token bound to a key, as `call` does. Tool names and descriptions are the upstream's: the text output escapes their control characters, keeping a description's line breaks and tabs (SR-118).

### `lease revoke <ID> [--reason TEXT]`

Revoke a lease and every lease delegated from it. `--reason` is stored with each revoked lease: 1 to 500 characters with no control or invisible formatting character, or the server refuses it and revokes nothing. Without it the reason is `revoked by` and the name of the caller. Needs the admin token.

### `lease revoke --user SUB | --chain-id ID | --session ID [--preview] [--reason TEXT]`

Revoke every unrevoked lease of one originating user (`--user`, the `sub` of the chain's originating user), of one delegation chain (`--chain-id`, the `chain_id` of its audit records, which is its first hop's lease) or of the chain that opened one MCP session through the proxy (`--session`, the raw `Mcp-Session-Id`), each with everything delegated from it ([`POST /admin/leases/revoke`](http-api.md#revoke-by-user-or-chain)). Give exactly one of a lease id, `--user`, `--chain-id` and `--session`. `--preview` lists what would be revoked and changes nothing. `--reason` has the rules of the form above. Leases registered before the server recorded subjects have none, so `--user` does not find them; `--chain-id` does. Needs the admin token.

```text
$ attenuo lease revoke --user alice@example.com --reason "laptop stolen"
selector  user alice@example.com
matched   2 lease(s)
revoked 3 lease(s)
  0b7e...
  6f1c...
  a93d...
reason    laptop stolen
audit     3f2a...
```

The matches come first, then the descendants the cascade reached. With `--preview` the output starts with `preview: nothing was changed`, says `would revoke`, and has no reason or audit line. `--json` prints the server's answer.

With `--session` the server hashes the id and resolves it to the chain that opened the session ([Revoke by session](http-api.md#revoke-by-session)). The output names the session by its audit tag, never the id, and adds a `chains` line:

```text
$ attenuo lease revoke --session 3b9f0c1e-... --preview
preview: nothing was changed
selector  session 9c2e41d07a5b
chains    6f1c...
matched   2 lease(s)
would revoke 2 lease(s)
  6f1c...
  a93d...
```

The same id assigned by two upstreams to two principals is two sessions, and `--session` matches the chains of both: check the `chains` line of `--preview` before you revoke. A selector that also names the upstream is not built yet. A session the server has no record of prints `chains    none recorded for this session` and matches nothing. The id is a command-line argument, so it lands in shell history; it is useless without the session owner's token (SR-11), and after the revocation that token's chain is dead.

### `lease show <ID>`

Show a lease's state. Needs the admin token.

### `lease tree <ID> [--max-nodes N]`

A dry run of `lease revoke`: shows what a revocation of `ID` would reach and changes nothing (`GET /admin/leases/{id}/tree`). Prints the lease's ancestors nearest first, then the lease and everything delegated from it as an indented tree. Each lease shows the agent it was issued to, its state (`active, expires ...`, `REVOKED <time> (<reason>)` or `expired ...`) and the audit `seq` that issued it. The last line is `would revoke N lease(s)`, the count a revoke sent now would return. `--max-nodes` caps the listing (server default 1000, at most 10000); when the cap cuts it short, a `truncated:` line says so, and `would revoke` still counts the whole subtree. When the server cannot use a key of values it keeps sealed (`keys_unavailable`), a `sealed:` line says that what is not shown is not known, and an agent that the server could not read is `(agent sealed)`. When only the record that issued a lease cannot be opened (`agents_unopened`), a `sealed:` line says of how many leases that is so, and why. Needs the admin token. In the examples ids are shortened and times are cut to the second; the CLI prints them in full (`2026-10-23T22:13:22.418406557Z`).

```console
$ attenuo lease tree 4cf28235-...
root lease (no ancestors)
4cf28235-...  planner  active, expires 2026-10-23T22:13:22Z  issued #1
└─ 0ee3ac8b-...  coder  active, expires 2026-10-23T22:13:22Z  issued #3
   └─ 6dd4e10a-...  reviewer  REVOKED 2026-10-23T22:08:23Z (rotated)  issued #4
would revoke 2 lease(s) if revoked now
```

A lease whose hop has run limits ([ADR-0010](../decisions/0010-run-limits.md)), or that something was charged under, gets its budget on the lines under it, from the node's `budget` member ([Lease tree](http-api.md#lease-tree)). There is one `limit` line per limit: `<server>/<tool> <kind> [<arg>] <used>/<max> (<remaining> left)`. `used` is calls for `calls`, the sum for `sum`, the number of values seen for `distinct`, and for `calls_per` the most calls any one value has had, with the number of values seen after what is left. A host-derived argument shows as `url#host`. On a run's root lease, one `usage` line per destructive tool gives the run's calls, amount and number of destinations. A lease issued by a server that did not keep its hop's limits prints `limits not recorded` and then its counters as `cap <n> <kind> [<arg>] <used> used`. A lease with no limits and no charges adds nothing, so a tree without run limits looks as above. Every call is charged to every hop it passes through, so the smallest figure left along a branch is what its lowest lease can still spend. There is no flag to hide the budget lines: they are indented inside their lease's branch, and their number is bounded by the limits in each token. `--json` prints the server's answer unchanged.

```console
$ attenuo lease tree 7a1c90e2-...
root lease (no ancestors)
7a1c90e2-...  planner  active, expires 2026-10-24T14:20:00Z  issued #1
│    limit bank/send_money calls 1/3 (2 left)
│    limit bank/send_money sum amount 40/100 (60 left)
│    limit web/get_webpage distinct url#host 2/3 (1 left)
│    usage bank/send_money: 1 calls, amount 40, 1 destinations
└─ 5e21d4b0-...  coder  active, expires 2026-10-24T14:20:00Z  issued #2
        limit bank/send_money calls 1/2 (1 left)
        limit bank/send_money calls_per to 1/1 (0 left, 1 values)
        limit web/get_webpage distinct url#host 2/2 (0 left)
would revoke 1 lease(s) if revoked now
```

The run's root lease (the first line when `ID` is the root, otherwise the last ancestor) also gets the per-user windows of the run's originating user ([run limits phase 3](../design/run-limits-phase3.md)), from the tree's `user_windows` member, after its budget lines: one `window <kind> <start> <server>/<tool>: <calls> calls, amount <amount>` line per tool the run used and window kind a loaded policy reads, with the window's start in UTC. The figures count every run of that user, not only this one. A run issued before the server kept the user's issuer (schema version 4) prints `user windows not recorded (lease issued before schema version 4)` instead; a run with no usage, or a deployment whose policies read no window, adds nothing, and so does a server older than the member. When the server's cap cut the list, a `user windows truncated: only N listed` line follows.

```console
$ attenuo lease tree 7a1c90e2-...
root lease (no ancestors)
7a1c90e2-...  planner  active, expires 2026-10-24T14:20:00Z  issued #1
│    usage bank/send_money: 1 calls, amount 40, 1 destinations
│    window day 2026-10-24T00:00:00Z bank/send_money: 3 calls, amount 120
└─ 5e21d4b0-...  coder  active, expires 2026-10-24T14:20:00Z  issued #2
would revoke 1 lease(s) if revoked now
```

### `budget refund <ID> --reason TEXT`

Give back to every run-limit counter what one allowed decision charged, once, for a call whose effect did not happen (`POST /admin/budgets/refund`). `ID` is the decision record's id: the `id=` that `audit tail` prints for the allowed call, or the AuthZEN `context.decision_id`. `ID` may also be the id of the `deny` that stopped an allowed call after its allow was recorded (the `id=` of a line that says `stops allow <allow id>`, or the `data.decision_id` the agent got): the refund is then the allow's, and `decision_id` in the answer and the audit record is the allow's id. `--reason` is required, must not be blank and has at most 500 characters with no control or invisible formatting character; it is recorded in the `admin.budget.refund` audit record the server appends. The run usage the decision charged is given back too, but `refunded` counts only the token-limit counters, so a call that charged usage alone answers 0. A `distinct` value counts as refunded only when no other unrefunded decision used it (SR-62): until then it stays counted, and a refund that frees nothing answers 0. `--json` prints the server's `{decision_id, refunded, reason, audit_id}`. Needs the admin token.

```console
$ attenuo budget refund 9f35c2a1-... --reason "upstream timed out"
decision  9f35c2a1-...
refunded  2 limit counter(s)
reason    upstream timed out
audit     e1b04d7c-...
```

When the server refuses, one line goes to stderr and nothing to stdout, with `--json` too:

| Server answer | Message | Exit status |
| --- | --- | --- |
| 404 `not_found` | `error: ` and the server's detail, which says which case it is: ``unknown decision `<id>`: no audit record has this id; nothing to refund``, ``decision `<id>` charged nothing: ...`` or ``decision `<id>` charged no run limit, only run usage, ...`` (see [Budget refund](http-api.md#budget-refund)); from a server without that detail, `error: no charge is recorded for decision <id> (it charged no run limit or run usage, or its charge log was pruned); nothing to refund` | 2 |
| 409 `already_refunded` | `error: the charge of decision <id> was already refunded` | 3 |
| 410 `charge_pruned` | `error: the charge of decision <id> was pruned ([leases] run_state_retention_seconds after its run ended); it can no longer be refunded` | 4 |
| anything else | `error: server answered ...` | 1 |

Exit 3 lets a script that retries a refund tell "already done" from "nothing to do", and exit 4 tells "too late: the charge log no longer has it" from both. If the refund stood but its audit record could not be written, `audit` reads `- (the refund stands, but its audit record was not written; see the server log)` and the exit status is 0.

### `connection delete --issuer URL --user-key KEY`

Delete every connection of one user to a tool ([`POST /admin/connections/delete`](http-api.md#delete-a-users-connections)), for example when the person leaves. It ends the user's sessions on the connect pages first, and asks each tool to end its login after the delete. Stop the person at your identity provider and revoke their runs (`lease revoke --user`) before it: a user who can still sign in can connect again. `lease revoke --user` takes the `sub`, and `--user-key` the user key, which is another value when the `[[idps]]` entry has a `user_key_claim`. **No server has connections yet**, because [`[connect]`](config.md#connect) is refused at start. A server without it answers 404, and the command exits 1. Needs the admin token, with the role `operator`.

| Option | Meaning |
| --- | --- |
| `--issuer URL` | The `issuer` of the `[[idps]]` entry that signs the user in, letter for letter. Required. |
| `--user-key KEY` | The user there: the value of the claim that `user_key_claim` names, `sub` by default. The connect page shows it to the user. Required. |
| `--reason TEXT` | Recorded with the delete: at most 500 characters, on one line. Without it the server writes `deleted by <operator>`. |

```console
$ attenuo connection delete --issuer https://idp.example --user-key 00u1a2b3 --reason "left the company"
user      00u1a2b3
issuer    https://idp.example
sessions  1 page session(s) ended
deleted   2 connection(s)
  5b0c...  github: the tool is asked to end the login
  9e41...  tracker: the tool is not asked to end the login
reason    left the company
audit     e1b04d7c-...
```

A user without a connection is no error. When no `[[connect.sign_in]]` entry of the server has the issuer, the line `issuer` says so. If nothing was deleted either, that is most likely a typing mistake: an `error:` line goes to stderr, with `--json` too, and the exit status is 2.

When not all connections are known to have gone, the server's answer is an error, the message says what to do and which connections went, and the exit status is 1. `--json` prints the server's answer, also this one.

The answer can take about a minute while an identity provider or a tool does not answer, so this command waits for 120 seconds, and not for 30 as the others do. After that it says so and exits 1. The delete goes on at the server: send the same command again to know what became of it. If the delete stood but its audit record could not be written, `audit` reads `- (the delete stands, but its audit record was not written; see the server log)`.

### `audit tail`

Show the most recent audit entries, oldest of them first. Filters keep only matching entries, so `audit tail -n 5 --decision deny` is the last five denials. Needs the admin token.

| Option | Default | Meaning |
| --- | --- | --- |
| `-n`, `--lines` | 20 | How many entries. |
| `--before SEQ` | the head | Show the `-n` matching entries just below `SEQ` instead of the newest (the range `to=SEQ-1` of `GET /admin/audit`). To page back, pass the oldest `seq` shown. Not with `--follow`. |
| `-f`, `--follow` | off | Keep polling for new matching entries. |
| `--interval-ms` | 1000 | Polling interval with `--follow`. |
| `--kind` | all | Record kind: `decision`, `tool_result`, `approval_request`, `approval_grant`, `exchange`, `root_token`, `lease_renew`, `lease_revoke`, `admin` or `search`. Repeatable, or comma-separated; any of them matches. |
| `--decision` | all | `allow` or `deny`. It matches every kind whose record carries that decision: the `tool_result` record of an allowed call is `allow` too, so add `--kind decision` to get only decision records (for example to find the `id=` for `budget refund`). An allow that the lease re-check stopped before the forward is still an `allow` record; the `deny` that stopped it prints `stops allow <allow id>` (see below). |
| `--reason` | all | The record's `reason` (`policy_deny`, `lease_revoked`, ...). |
| `--subject` | all | The originating user. |
| `--agent` | all | An agent anywhere in the record's chain. |
| `--lease` | all | A lease anywhere in the record's chain. |
| `--upstream` | all | The MCP upstream the call went to (the record's `server`). `--server` after `audit tail` is a deprecated spelling; the attenuo server URL is the global `--server` before the subcommand. |
| `--tool` | all | The tool. attenuo's own records use `token.root`, `token.exchange`, `lease.renew` and `admin.*`. |
| `--chain-id` | all | The delegation chain (the lease id of its first hop). |
| `--arguments-digest` | all | The digest of the call's arguments (the record's `arguments_digest`). |
| `--since`, `--until` | | RFC 3339 times: records with `at` in `[since, until)`. |

A call whose leases were revoked (or expired) after its allow was recorded and before it was forwarded is stopped ([audit log](../concepts/audit-log.md#calls-stopped-after-their-allow)): its allow stays in the log, and a later `deny` with the lease reason names it. That line reads `DENY ... reason=lease_revoked  stops allow <allow id>  id=<its own id>`. To list them, `attenuo audit tail --kind decision --decision deny --reason lease_revoked` and look for `stops allow`.

Refused token exchanges and refused lease renewals are kind `decision`, not `exchange` or `lease_renew`, so `--kind exchange` lists issued exchanges only. Find the refusals by tool and decision, then open one by the `decision <id>` the CLI printed under the error:

```sh
attenuo audit tail -n 50 --tool token.exchange --decision deny   # refused exchanges
attenuo audit tail -n 50 --tool lease.renew --decision deny      # refused renewals
attenuo audit tail --tool token.exchange --reason exchange_widening
attenuo audit show --id 6685bd7f-cbb3-48e5-ab05-f2b8ceae9a61
```

The filters are the query parameters of `GET /admin/audit` (see [Querying the audit log](http-api.md#querying-the-audit-log)): exact matches, combined with AND. A bad kind, decision or time is refused before any request. The CLI reads newest first (`order=desc`, with `to` for `--before`) and keeps following `next_cursor` until it has `-n` entries, because a filtered page can come back short, even empty, when the server stops scanning. `--follow` then reads forward with `from` just above the head, follows `next_cursor` while it is set, and polls again from above the last `seq` it read. With `--json` each entry is one JSON line.

The line of a sealed entry that the server did not open says so and why, as `(sealed: its key cannot be had now)`, in place of `server/tool`, the agents, the user and the details of its kind: the log keeps only keyed tags of the names in the clear ([the reasons](http-api.md#querying-the-audit-log)). `(sealed: the server did not ask for its key in this answer)` is of an entry left out because one answer asks for a bounded number of keys. The same command shows more of them when it is run again, because the keys it got are in the server's memory by then, and `audit show` with the seq opens that one. `--follow` prints each entry once: one that came as not asked for is not printed again when its key is there. Run the command without `--follow` to see it. No released server writes sealed entries yet.

Every line starts with the sequence number and the time. Decisions, token issuance, lease and admin records show `ALLOW` or `DENY`, `server/tool`, the agents and user, the `reason` and the record id. Records that are not decisions show their kind where `ALLOW`/`DENY` would be, and the details of that kind in place of the reason. Shown here with ids and times shortened:

```text
#3    2026-10-24T08:45:18Z  ALLOW github/read_file  assistant for alice  reason=policy_allow  id=9f35...
#4    2026-10-24T08:45:18Z  tool_result  github/read_file  assistant for alice  decision=9f35...  label=untrusted size=149  id=a70d...
#5    2026-10-24T08:45:18Z  DENY  github/create_issue  assistant for alice  reason=approval_required  id=b9ad...
#6    2026-10-24T08:45:18Z  approval_request  github/create_issue  assistant for alice  decision=b9ad...  approval=1388... expires=2026-10-24T08:47:18Z  id=7a41...
#7    2026-10-24T08:45:18Z  approval_grant  github/create_issue  assistant for alice  decision=b9ad...  approval=1388... outcome=grant by=operator  id=e966...
#8    2026-10-24T08:45:19Z  search  github/authzen.search  assistant for alice  evaluated=4 permitted=3  id=c2e1...
```

- `tool_result`: `decision=` is the call it answers (`-` for a request or notification the upstream sent on its own, whose tool is its method or `(other method)`, and for an error it sent with a null or missing id or in answer to a request that got no decision, whose tool is `(other method)`), `label=` is `untrusted` or `trusted`, `size=` the bytes of the canonical result; ` error` follows when the upstream answered a call with a JSON-RPC error. The content is not stored.
- `approval_request`: `decision=` is the gated decision, `expires=` when the approval stops being usable.
- `approval_grant`: `outcome=` is `grant` or `decline`, `by=` is `user` or `operator`.
- `search`: one AuthZEN action search. `evaluated=` is how many candidate tools it evaluated, `permitted=` how many it returned. It is not a decision.
- `exchange`, `root_token`, `lease_renew`, `lease_revoke` and `admin` records already name themselves in `server/tool` (`attenuo/token.exchange`, `attenuo/admin.lease.revoke`, ...) and print as before. `audit show` prints the same first line.

### `audit show <SEQ>` / `audit show --id <UUID>`

One entry with its context, from `GET /admin/audit/entries/{seq}` or, with `--id`, `GET /admin/audit/records/{id}` (the `decision_id` that denials and AuthZEN answers return). Prints the entry line as `audit tail` does, then the record's kind, chain and policies, the run limits the record names (for an allowed call, `charged` with one line per limit it was charged against: `hop <n> cap <i>  <kind> [<arg>]: <used after> of <max>`; for a `budget_exhausted` denial, `refused by  hop <n> cap <i>  <kind> [<arg>]: <used> of <max> used, the call asked for <requested>`), its hashes, the state of each lease in its chain now (root first; `unknown to the lease registry` for a lease the registry does not hold), the stored checkpoint that covers the entry (or that none does yet), and whether the policy was reloaded after it, or that this is not known because the key to search the log cannot be used. For an entry that is stored sealed, a `record` line says that the server opened it, or that it did not and why. An entry that was not opened prints as `(sealed: <why>)` in place of the names, here and in `audit tail`, and the command shows only what the log keeps in the clear: the lines it leaves out are not known. A missing entry is a 404 and a malformed id a 400 (exit 1). `--json` prints the server's `{entry, lease_states, covered_by_checkpoint, policy_reloaded_after}`. Needs the admin token.

### `audit checkpoints [--cursor CURSOR] [--limit N]`

List stored checkpoints, newest first, one line each (`seq`, time, `kid`, head hash), from `GET /admin/audit/checkpoints`. When more are older, the last line is `older: audit checkpoints --cursor <next_cursor>` (with the `--limit` you gave, if any), the command for the next page. Read-only: unlike `GET /admin/audit/checkpoint` it never signs a new checkpoint. `--limit` defaults to the server's 100, at most 1000. Needs the admin token.

### `audit verify`

Walk the whole hash chain and verify the signed checkpoints against the server's keys of the audit log. Prints whether the chain is intact, then the checkpoint status: how many checkpoints exist, the last signed `seq`, how many entries come after it, and any invalid checkpoint with its reason. It also prints each run whose span count (`run_span_counts`, schema version 10) differs from the rows of its span index, `span count of run <id> WRONG: <recorded> recorded, <rows> rows in its span index` (the first 20), then `span counts: WRONG for <n> runs ...`. A wrong span count is lease-store state, not a chain failure: the chain line still reads `audit chain OK` when the chain verifies. Exits 2 if the chain is broken, a checkpoint is invalid or a span count differs (`ok` or `span_counts_ok` false in `--json`). The next start of the server recounts the span counts. Needs the admin token.

The report also names the widest stretch of entries between two neighbouring verified checkpoints: `widest stretch between checkpoints: N entries, after seq A through seq B`. The start of the log counts as a point (genesis, or the prune boundary after a prune); the start of an export that begins later does not, and neither do the entries after the last checkpoint (`unsigned_tail`). With a healthy signer, count checkpoints are at most `[audit] checkpoint_every` entries apart, so the command compares the stretch with that interval: the server's own `checkpoint_every` (it is in the verify answer), or `--expect-checkpoint-every` when given. When the stretch is wider, the line is instead `WARNING: no checkpoint between seq A and seq B: the checkpoint at seq B alone covers the N entries after seq A, more than checkpoint_every (E). They are still covered by that checkpoint.` (for a stretch from genesis: `no checkpoint before seq B: the checkpoint there alone covers the first N entries, ...`). A wide stretch is not a failure: the result and the exit code stay the same. It happens when the signer was down or behind, since a signer that comes back signs the head, not each boundary it missed, or when `checkpoint_every` was larger when those entries were signed. With `checkpoint_every = 0` (count checkpoints off) there is no warning. With `--json` the facts are fields: `widest_checkpoint_gap` (`{after_seq, through_seq, entries}`, or null), `checkpoint_every` (from the server, without `--file`), and `checkpoint_spacing` (`{expected_every, expected_from, wider_than_expected}`, where `expected_from` is `"server"`, `"flag"` or null).

When the chain holds sealed entries (records encrypted under a customer-held key, [ADR-0040](../decisions/0040-customer-held-encryption-keys.md)), the command checks them without the key: the form of each envelope, its hash, its link and the checkpoints over it. It then prints `sealed entries: N. Their hashes, links and clear headers were checked, not what is sealed in them: that needs the key`, and `--json` has `sealed_entries` (left out when there is none). After the record that encryption was turned on (`encryption.enable`), after the record of a key taken into use, and after a sealed entry, a clear entry is a break, except the few records that say nothing of a call: the record of an encryption key taken into use, the three records that the keys could not be reached, were withdrawn or can be used again (`encryption.key_unreachable`, `encryption.key_withdrawn`, `encryption.key_restored`), the record that they were wrapped again under a newer version of the customer's key (`encryption.rewrap`), and a denial or an operator's lease revocation recorded while the key could not be used. No released server writes any of these yet. In a tenant's chain that was brought in with `attenuo tenant import`, the rule starts again at the first of the tenant's own rows, when that row is its `tenant.import` record: the source's encryption says nothing of the tenant's own records. A `tenant.import` record anywhere else does not do this. A later release may allow more clear records after a sealed entry, which this one reports as a break, so verify an export with a release at least as new as the server that wrote it. The lease and chain ids of such a record, and of an envelope, are not checked for their form. A clear entry that stands in a file before the first of these records in it is not found from that file alone, although encryption may have begun in an earlier one: give the earlier files too.

An export whose range holds a sealed entry is in format `attenuo-audit-export-v4`, for every chain (no released server writes it). A sealed entry in a file of format v2 or v3 is refused with an error that names its seq. The record id of a sealed entry is on one entry only: an entry that repeats it, or a sealed entry with the id of an entry before it, is a break at its seq, and the command then prints `why: the record id <id> of a sealed entry is on two entries: seq A and seq B of the file` (`also: ...` when the chain breaks at an entry before B too; with `--json` the report has only `first_bad_seq`). Two clear entries with one id are not looked at.

#### Records of a later version

A later version of attenuo can add members to audit records. This version cannot say what such a member means, and it says so instead of calling the log broken:

```text
records NEWER than this version: 2, the first at seq 41, with members it does not know: "labels.example". A checkpoint covers each of them, and their hashes and links are right. What these members say was not checked, so this is not a pass: verify with a newer version of attenuo
```

The command then exits 3, and the chain line reads `audit chain links: N entries verified`, not `OK`. Exit 3 means that all of this holds:

- Each of these records, as it is stored, has the entry hash and the link the log names, and a checkpoint at or after it verifies under the keys given. So nobody without the signing key changed it after that checkpoint was signed.
- Without the members this version does not know, each of them is a record as this version writes it. A record of a `kind` that is not known, or with a new value in a member that is known, is not covered by this: it is a break, or an error with `--file` (exit 1), as before.
- Nothing else is wrong. Any break, invalid checkpoint or anchor, wrong span count, file that does not link, or mismatch with `--checkpoints` exits 2, whatever else the log holds.

A record with unknown members that no valid checkpoint covers is a break at its seq (exit 2), with `--allow-unsigned-tail` too, and a line says why: without a checkpoint nothing tells it from a changed record. In an encrypted chain, a clear record with unknown members is a break where only a few clear records of a fixed form may come (the sealed entries above), and a sealed entry is never read this way.

Exit 3 is not a pass. `ok` is `false`, and `--json` has `newer_records`: `entries` (how many), `first_seq`, `members` (up to 8 names, each cut at 64 characters; a name inside an object has the object's name before it, as in `labels.example`), and `unsigned_seq`, the seq of the first one that no valid checkpoint covers (left out when another break comes before a checkpoint that may cover it). With `--open` no key is asked for. Only `audit verify` and `GET /admin/audit/verify` read a log this way. Everything else that reads the records of a log refuses one with members it does not know: an export by a server of this version, a prune, an import and `audit compact`. A server of this version does not sign a checkpoint at such a record. It can sign one at a later record, since it does not always read the records before the one it signs at. So on a log that such a server wrote to, exit 3 does not show who wrote the records of a later version, only that they have not changed since.

#### Verifying files

With `--file` it verifies an export offline instead and needs no admin token. The check is strict: it exits 2 unless the file holds an entry, every entry in it is inside the range its header declares, the file covers that whole range, and every entry is covered by a valid checkpoint in the file.

Give `--file` more than once, oldest file first, to check the archives of earlier prunes and the retained export as one log: `attenuo audit verify --file archive-1.jsonl --file archive-2.jsonl --file retained.jsonl`. Each file is verified strictly on its own, then each pair of neighbours must link: the seqs are contiguous, the later file's first `prev_hash` is the earlier file's last entry hash, the earlier file ends at a checkpoint at its last seq that signs that hash, and an anchor in the later file's header, if present, names the earlier file's end (the hash link is what binds the files; the anchor is checked when it is there). When an earlier file holds a sealed entry, the record that encryption was turned on or that of a key taken into use, a clear entry of a later file is a break here too, with the same exceptions, and in an imported chain up to the tenant's `tenant.import` record only. The record id of a sealed entry must be on no other entry of any of the files, however far apart they are. That finds a copy of an archived record that was added to the log after the prune; `audit verify` on the server, or the retained export alone, cannot find it, since the log then holds the id once. A pair that does not link is printed as `files do NOT link: <earlier> then <later>: <reason>`, a file that holds a sealed record's id twice as `file is NOT one log: <file>: <reason>`, and a changed entry in any file is reported at its seq in that file's block. The command exits 0 only when every file verifies and every pair links.

The set is not required to start at genesis. When every file verifies and every pair links, the command prints where the set starts: `files link: N files hold seq F..L as one log, from genesis` (the first file starts at seq 1), `..., starting right after the prune through seq X (the archives before it are not among the files)` (the first file starts at its header's anchor), or `..., starting at seq F, not at genesis: entries before it are not covered` (a partial `audit export` with no anchor). To check the whole log, the first file must be the first archive and the line must say `from genesis`. With `--json` a single file prints its report as before; several print `{ok, from_genesis, from_anchor, first_seq, last_seq, files, links}`, where each item of `files` is that file's report with its `file` path, and `links` lists each pair that does not link (`earlier`, `later`, `reason`; both name the same file when a sealed record's id is in it twice).

| Option | Meaning |
| --- | --- |
| `--file <PATH>` | Repeatable. An export from `audit export` or an archive from `audit prune` (JSON Lines, or the object of `audit export --format json`, format `attenuo-audit-export-v2`, `attenuo-audit-export-v3` for a chain other than the default one, or `attenuo-audit-export-v4` for a range with a sealed entry; older `v1` exports are refused, and so is an opened copy of `audit export --open`). Re-hashes every entry, checks the links, verifies each checkpoint signature and its head hash. Fails a file that is shorter than the range in its header, one that holds entries outside it, one with entries after its last valid checkpoint, and one with no entry (see `--allow-empty`). A filtered export (`audit export --kind`, `--chain-id`, `--tool` or `--decision`) is refused with an error: its chain has gaps, so nothing shows it is complete. |
| `--jwks <PATH>` | A file with the keys of the audit log: a saved [`/.well-known/attenuo-audit-keys.json`](http-api.md#keys-of-the-audit-log), or a JWK Set. A file in which an object has a member twice is refused. Without it, the keys are fetched from that path of `--server`, and only when the server answers `404`, as one from before the document does (0.6.0 is one), from its JWKS; any other failure is an error. The command then says so on stderr. A proxy that answers `404` for that path in front of a newer server leads the same way: the JWKS has no key of `previous_audit_key_paths`, so entries that such a key signed are reported as signed by an unknown key. A cache on the way may give the document of before a key rotation for up to five minutes, with the same report for the new key. The `authorities` of the document verify nothing. Without `--jwks` the check then only shows that the files are consistent with the keys the server publishes: someone who holds the host and its key can sign a rewritten log. Pass keys you saved yourself (the document saved with the export, its `kid`s noted where the server cannot change them) for a stronger check, and use `--checkpoints`. Without `--jwks` and with no server to reach, the command fails with an error that names the server and says to pass `--jwks`. Only with `--file`. |
| `--checkpoints <PATH>` | Checkpoints shipped off the host by `[audit.sink]`: the file sink's JSON Lines, webhook bodies one per line, or bare checkpoint lines. Each one inside the export's range must equal the export's checkpoint at that `seq` and match the entry hash there; a checkpoint signed again after it was shipped, or deleted, is a mismatch (exit 2). Two different shipped checkpoints for one `seq` and shipped copies that do not verify under the keys are reported too. The Python SDK (`attenuo.audit.cross_check`) and the TypeScript SDK (`crossCheck`) report the same findings, for the shipped anchors below too. Shipped checkpoints below the export's range (pruned, or in an earlier archive) are counted as `below_range` and not compared. The lines of a prune's anchor (`format` `attenuo-shipped-anchor-v1`, shipped by the same sink, `[audit.retention]`) are checked as well: each must verify under the keys and agree with its envelope; the anchor of the boundary right before the export's first entry must equal the anchor in the export's header (an export whose header anchor is not in the shipped file fails); and an anchor whose prune record is inside the export but whose boundary is at or past the export's start means the log was rewound to before that prune (a restored backup), reported as `REWOUND`. The export's entry at the seq of a shipped prune's record, when it holds one, must hash to the anchor's `prune_entry_hash`. Anchors whose prune record lies past the export's end (an archive taken before that prune) are counted and not checked, unless their boundary lies inside the export's range: an export that holds entries a later shipped prune removed, without that prune's record, was taken before that prune or comes from a log rewound to before it, and fails with a line naming the shipped prune (check an export taken now). Shipped checkpoints above the export's end are counted and printed as `note: N shipped checkpoints are newer than this export`: for the retained export or the last file of a set, that note means the file is cut short or the log is shorter than what was shipped, and `--expect-head` makes it a failure. An older CLI or SDK fails on a shipped file that holds an anchor line, so upgrade them before the first prune. With `--json` the report gains a `shipped` object (`in_range`, `matched`, `beyond_range`, `below_range`, `mismatches`) and a `shipped_anchors` object (`shipped`, `checked`, `matched`, `beyond_range`, `mismatches`), and the top-level `ok` covers all three checks; `expect_head` says whether `--expect-head` applied to the file. With several files each one is checked against the shipped file. Only with `--file`. |
| `--allow-unsigned-tail` | Accept entries after the file's last valid checkpoint, which only the hash chain covers: an export taken while the log was ahead of its newest checkpoint. They are still reported (`unsigned_tail`). Entries outside the header's range fail either way. With several files it applies to the last one only. Only with `--file`. |
| `--allow-empty` | Accept an export with no entry: of a log that has none yet, or of a range past the head. Without it such a file fails (exit 2, `empty_rejected` with `--json`), since it shows nothing of what the log holds. A file that holds no entry although its header names some is truncated and fails either way. Files given together never link when one of them is empty. Only with `--file`. |
| `--expect-head` | The export is to run to the head of the log. A shipped checkpoint past its end is a mismatch, and so is a shipped prune anchor whose prune record is past it (exit 2). A shipped file with no checkpoint of an entry fails too: nothing in it shows how far the log ran. An export with no entry ends at seq 0, whatever range its header names, so it fails, with `--allow-empty` too, against any shipped file. An export that starts after the newest shipped checkpoint fails too, unless its header holds the anchor of the prune before it, or its first entry follows the one that checkpoint signs. The start is not checked otherwise, so a file that starts late can pass: the report says which entries before it are not covered. A script that has to know that no entry is missing reads `from_genesis` and `from_anchor` in the `--json` report too, or gives every file of the log. A log that has no entry yet cannot pass with this flag. Collect the shipped copies first and export after that, or a checkpoint signed in between fails an export that is whole. It says nothing about entries after the last shipped checkpoint: no shipped copy shows those. With several files it applies to the last one only, so the last file has to hold the newest shipped checkpoint or start as said above, also when an earlier file holds that checkpoint. Only with `--checkpoints`. |
| `--expect-checkpoint-every <N>` | The interval of count checkpoints to hold the log to (the `[audit] checkpoint_every` of the server that signed it). A stretch between checkpoints wider than `N` prints a warning; the result and the exit code do not change. Without `--file` it replaces the server's own setting; with `--file` nothing else gives the interval, and without it the widest stretch is shown with no warning. `0` means count checkpoints were off: no warning. |
| `--tenant <NAME>` | Verify this tenant's audit chain, not the default chain's. Without `--file`, the server walks it (`GET /t/<tenant>/admin/audit/verify`, with a token of that tenant's operators). With `--file`, the files are exports of it: every entry must name the tenant, and every checkpoint and prune anchor must be signed for it (version 2). An export of a tenant's chain is in format `attenuo-audit-export-v3` (`attenuo-audit-export-v4` with a sealed entry) and names its chain in its header, so a file that names another chain is refused before any check, with the flag that reads it (`--tenant <other>` or `--platform`). An export of format v2, which has no `chain` member, is read as the tenant's native chain. A file of format v4 with no `chain` member is the default chain's and is refused here. Without `--jwks` the keys are fetched from `<server>/t/<tenant>/.well-known/attenuo-audit-keys.json`, with the same fallback to the tenant's JWKS on `404`. `--tenant default` is the default chain. Not with `--checkpoints` or `--platform`. |
| `--platform` | Verify the platform chain (tenancy on), not the default chain. Without `--file`, the server walks it (`GET /admin/platform/audit/verify`, a platform operator's token). With `--file`, the files are exports of it (`audit export --platform`, format v3); a file that names another chain is refused. Without `--jwks` the keys are fetched from `GET /admin/platform/audit/keys`, which needs the admin token; save that JWK Set off the host when the platform key is made or rotated, and pass it with `--jwks`, for a check that does not trust the server. Not with `--checkpoints` or `--tenant`. |
| `--source-jwks <PATH>` | With `--file --tenant` and `--imported-through`: the JWK Set of the source store of the tenant's imported chain, the keys that signed what the chain held before `attenuo tenant import`. A file in which an object has a member twice is refused. In the imported section a checkpoint or prune anchor counts only when signed by one of these keys; a checkpoint there signed by a key of `--jwks` fails, and these keys never sign a version 2 checkpoint or anchor. A key in both `--jwks` and `--source-jwks` is refused with an error. Refused for a native chain and for the default chain (`--tenant default`): neither is imported. |
| `--imported-through <SEQ>` | With `--source-jwks`, required: the last seq of the tenant's imported section, as you know it from the import (the source's head seq). Take it from your own record of the import, never from an export file, not even from its header's `v2_from_seq`: a number read from the file checks the file against itself. The export's header gives the chain's form too, but nothing signs the header: a header that said the import ended later would let the source's keys vouch for rows the tenant's chain never held. Each file's form must end the import at this seq, or the command refuses the file with an error that says so. When a file holds the tenant's first own row (one above this seq), that row must be its `tenant.import` record and a checkpoint of the tenant's own keys must cover it. |

For a tenant's or the platform chain the report names the chain and its form: a line `chain: <name> (genesis_version G, base_seq B, v2_from_seq V)`, and with `--json` a `chain` object (`name`, `genesis_version`, `base_seq`, `v2_from_seq`, `form_signed`), which the default chain's JSON report has too. Nothing signs the header, so `form_signed` is `true` only when the file verified and signatures checked in it prove the form. For a chain started on the server, the file must start at seq 1 with the genesis value of that form and hold a checkpoint that verified. For an imported chain, the file must prove both ends of the import: it holds the first of the chain's own rows (its `tenant.import` record) under a checkpoint of the tenant's own keys, and it starts from the source's genesis (`base_seq` 0) or from the header's anchor at `base_seq`, signed by a key of `--source-jwks`. A file with no checkpoint (`--allow-unsigned-tail`) and a file that starts later in the chain can still verify, but do not prove the form. With `--checkpoints`, shipped items that disagree with the file make it `false`, and shipped items never prove a form by themselves. With several files each one is judged alone, also when they link: a later file of a chain has `form_signed` `false` even when the file before it proves the form. The `chain` object at the top level of the JSON repeats the first file's, so its `form_signed` can be `true` while the set's `ok` is `false`. For any other file the form is only what the header states: the line ends with `, as the header states, not signed`, and `form_signed` is `false`. Files given together must name one chain in one form, or the pair is reported as not linking.

The tenant and platform chains exist only with [`[tenancy]`](config.md#tenancy) on.

#### Opening the sealed entries

With `--file`, `--open --keys <bundle> --kms <file>` also opens every sealed entry of the files and checks what is in it. Nothing of what was opened is printed or written. No server is asked: the KEK is the one the `--kms` file names, used as you. [Opening a sealed log offline](../concepts/audit-log.md#opening-a-sealed-log-offline) has the steps from the bundle to the verdict. No released server seals entries yet.

```sh
attenuo audit verify --file archive.jsonl --file retained.jsonl --jwks audit-keys.json \
    --open --keys keys.json --kms kms.toml
```

| Option | Meaning |
| --- | --- |
| `--open` | Open the sealed entries of the files. Needs `--file`, `--keys` and `--kms`. Without `--file` it is refused: the server opens each of its own entries before it signs a checkpoint over it. |
| `--keys <PATH>` | The key bundle of the tenant whose log the files are, from [`encryption export-keys`](#encryption-export-keys). A bundle of another tenant, and one that has none of the data keys the files name, is refused before any key is asked for, and the report says so. Only with `--open`. |
| `--kms <PATH>` | A TOML file with one `[encryption]` section, as [the server's config](config.md#encryption) has it, and nothing else. It must be owned by you and open to nobody else (mode `0600` or `0400`), or owned by root and at most readable by its group: it says where the keys are unwrapped. These rules can be checked on Unix only; on Windows the file is always refused, so `--open` does not work there. With `backend = "vault"` the wrapped keys go to that Vault, with the token of `token_path`, which needs `update` on `<mount>/decrypt/<key>` and `read` on `auth/token/lookup-self`, and nothing else. Only with `--open`. |

Every check without a key runs first and is as strict as without `--open`, and its report is printed whatever `--keys`, `--kms` or the KEK then says. When one fails, the command exits 2 and asks for no key. Then, for each sealed entry, the key it names must be the one its own record **in the files** names, and the record in the envelope must be the one the clear header describes, keyed tags included. A record of a key counts for an entry when a checkpoint covers the record. One in the unsigned tail (`--allow-unsigned-tail`) counts only for the entries after it, and in files that start at seq 1 a record counts only for the entries after it too. Each key is asked for once, one call takes 10 seconds at most and all of them together 30 minutes. Where the system cannot keep the process out of core dumps (macOS), a warning on stderr says so. The text ends with `opened: N of M sealed entries open under their keys and match their clear headers`, one line `NOT opened: ...` for each cause, and one line `key records DISAGREE: ...` when two records of one key taken into use (`encryption.dek_created`, `encryption.index_key_created`) do not say the same of it, whether or not an entry uses the key, and also when no entry of the files is sealed:

| Class (`--json`) | Meaning | What to do |
| --- | --- | --- |
| `not_in_bundle` | The bundle has no row of the key. | Export the keys again: a bundle holds the keys of the time it was made. |
| `no_key_record` | No file given holds an audit record of the key (`encryption.dek_created`, `encryption.index_key_created`) that counts for the entry, so nothing signed says which key it must be. When the files hold one that does not count, the line names its seq (`record_seq`). | Files that start after seq 1 (`from_genesis` of the first one is `false`): give the archive that holds it too. Files that start at seq 1: no archive helps. The server writes a key's record before it seals anything under the key, so treat the entry as one the server did not write. |
| `kek_refused` | The KEK of `--kms` does not unwrap the key. | Use the KEK the tenant's keys are wrapped with. |
| `key_service_away` | The key service did not answer or refused your credential. Nothing is known of these entries, and no further key was asked for. | Run the command again. |
| `time_used_up` | The calls of the key service together took the 30 minutes they may take. Nothing is known of these entries, and no further key was asked for. | A new run starts from the beginning. Give fewer files at a time, or find out why the key service is slow. |
| `does_not_match` | The key, its commitment or its purpose in the bundle is not what the audit log recorded. | Do not trust the bundle: take a new one from the server. If it stays, the store's key row was changed. |
| `does_not_open` | The key is the recorded one, and the entry does not open under it, or does not hold the record its header describes. | The server signed an entry that it could not have opened. Treat it as damage. |

| Exit | Meaning |
| --- | --- |
| 0 | The files verify, every sealed entry opened (or none is sealed), and no records of a key disagree. |
| 1 | The files verify, and `ok` is `false`: a sealed entry did not open, records of a key disagree, or the bundle, the `--kms` file or the KEK cannot be used. The report of the files is printed and says which. Also any error of the command itself, as without `--open` (an option missing, a file that cannot be read, no public keys): then stderr says which, and there is no report. |
| 2 | The files do not verify, as without `--open` and with the same report, whatever `--keys` and `--kms` hold. |

With `--json` the report, of one file or of several, gains a member `open`: `{ok, sealed_entries, opened, not_opened, records_disagree, keys_asked}`. Each item of `not_opened` is `{class, entries, first_seq, first_key}`, with `record_seq` for a `no_key_record` whose record is in the files and does not count. `records_disagree` is `null`, or `{keys, first_seq, first_key}`. The top-level `ok` covers it all. When the files do not verify, `open` is `{"ok": false, "skipped": "..."}`; when they do and the bundle, the `--kms` file or the KEK cannot be used, it is `{"ok": false, "error": "..."}`.

#### An export that passes without `--allow-unsigned-tail`

To get an export that passes without the flag, sign the head first (`GET /admin/audit/checkpoint`) and export up to it, or export up to an existing checkpoint with `audit export --to`.

### `audit export`

Write entries and the checkpoints inside the range. Needs the admin token.

| Option | Default | Meaning |
| --- | --- | --- |
| `--from` | the first entry | First sequence number: 1, or after a prune (`[audit.retention]`) one above its boundary, and the export then carries the signed anchor in its header. A `--from` or `--to` at or below the boundary is refused (410 `audit_pruned`). |
| `--to` | the head | Last sequence number, inclusive. |
| `--format` | `jsonl` | `jsonl` streams one object per line (header, entries, checkpoints). `json` writes one object `{header, entries, checkpoints}`. When `jsonl` goes to a terminal (standard output, or `--out /dev/tty`), each line is printed with `DEL`, the C1 controls and the invisible formatting characters written as `\uXXXX` escapes: still JSON with the same values, but not the server's bytes. To a file or a pipe the lines are the server's bytes, so that `audit verify --file` checks what was sent. `json` is always written escaped this way. |
| `--out` | stdout | Write to this file. A new file or an existing regular file is written to a temporary file next to it (`.<name>.partial-<pid>-<random>`), flushed to disk, and renamed to `--out` only when the server's body ended cleanly; an export the server cut short (a prune that committed while it streamed) exits 1 and leaves the old file as it was. A replaced file keeps its mode, but its owner becomes the user running the command. When `--out` is a symlink, a FIFO, a device or any other file that is not regular, or its directory is under `/dev` or `/proc` (`/dev/stdout`, `/dev/fd/N`, process substitution), the export is written to it directly, as before; a cut-short export then exits 1 with the partial text already written. |
| `--kind` | all | Keep only records of this kind: `decision`, `tool_result`, `approval_request`, `approval_grant`, `exchange`, `root_token`, `lease_renew`, `lease_revoke`, `admin` or `search`. |
| `--chain-id` | all | Keep only records of this delegation chain (the `chain_id` field: the lease id of the chain's first hop). |
| `--tool` | all | Keep only records for this tool, as on `audit tail`: an MCP tool name, or one of attenuo's own (`token.root`, `token.exchange`, `lease.renew`, `admin.*`). Exact match. |
| `--decision` | all | Keep only records with this decision: `allow` or `deny`. |
| `--tenant` | the default chain | Export this tenant's audit chain (`GET /t/<tenant>/admin/audit/export`, a token of the tenant's operators). The export is in format `attenuo-audit-export-v3` (`attenuo-audit-export-v4` when the range holds a sealed entry): its header names the chain and its form. `--tenant default` is the default chain. Not with `--platform`. |
| `--platform` | | Export the platform chain (`GET /admin/platform/audit/export`, a platform operator's token), in format v3. Verify it with `audit verify --platform --file`. |
| `--open` | off | Take an opened copy: the records of sealed entries in the clear, format `attenuo-audit-opened-v1`. See below. Not with `--format json`. |

#### An opened copy

`audit export --open` asks the server to open each sealed record with the chain's keys, so that a person or a program can read the log. It exists for a log whose records are stored sealed ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md)), which a server of this release refuses at start; the server answers 400 for a chain with no keys. It warns on stderr that the copy holds the records in the clear.

The copy is no evidence. The entry hash of a sealed entry covers the sealed form, which the copy does not have, so nobody can check it against the log. `audit verify --file`, `store import`, `tenant import` and the verifiers of the Python and TypeScript SDKs refuse the file and say what it is. Take an export without `--open` beside it when you need one that can be verified.

The header has the members of an export's, without the anchor. An entry that was sealed has `sealed: true`. One whose key was withdrawn, or that does not open, has its sealed form as `record`, and `unopened` with `key_withdrawn` or `not_opened`. The last line, `{"type":"end","entries":N,"opened":N,"unopened":N}`, counts them. There are no checkpoints.

- With `--out`, the file is readable and writable by its owner only (mode 0600), wherever it is (also in `/dev/shm`), and also when it replaces a file others could read. The copy is written to a temporary file beside it and takes its name only when it is whole, so a copy that fails, or is stopped with Ctrl-C, leaves the old file as it was. A command that is killed (`kill -9`), or a crash of the host, leaves the temporary file, `.<name>.partial-<pid>-<random>`, mode 0600: it holds records in the clear, so remove it. The command does not look for one of an earlier run. When it cannot remove its own after a failure, it names the file on stderr. A symbolic link stays, and the file it leads to is replaced in the same way. What the path is decides this, not its name: `--out /dev/stdout` with standard output redirected to a file replaces that file, also after `>>`, so what the file held before is gone.
- A terminal, a FIFO and any other device (`/dev/null`) are written as they are. So is standard output without `--out`: give a file you redirect to the mode it needs.
- SIGINT, SIGTERM, SIGHUP and SIGQUIT stop the copy. On Linux, one of them that the command was started to ignore does not: a copy started with `nohup` goes on when its terminal is closed, as an export without `--open` does. On another system it is stopped.
- The command exits 1 when the last line is missing or counts other entries than came, for example when a key could not be had while the server wrote the copy. Then `--out` is left as it was, and what went to standard output is not the whole copy.
- It exits 1 too when an entry could not be opened, and says how many. The copy is whole, and the file is kept.
- An answer that is no opened copy is an error, and nothing of it is written: a server of an earlier release does not know `open` and sends its ordinary export.

The filters combine, and apply inside `--from`/`--to`. A refused exchange or renewal is kind `decision`, not `exchange` or `lease_renew`, so `--kind` alone mixes it with every tool-call decision; `audit export --tool token.exchange --decision deny` (or `--tool lease.renew`) exports just those. A filtered export has a `filter` member in its header naming the filters it was taken with (`{"decision":"deny","tool":"token.exchange"}`) and cannot be verified with `audit verify --file` (its hash chain has gaps by construction): verify an unfiltered export, then filter. The same filters are `?kind=`, `?chain_id=`, `?tool=` and `?decision=` on `GET /admin/audit/export`; an unknown kind or decision, more than one kind, or an empty value is a 400.

### `audit prune`

Prune the start of the audit log through a checkpoint, after archiving it. The server must set `[audit.retention] prune = "manual"` or `"auto"` (otherwise the plan is refused with `prune_disabled`). Needs the admin token.

```sh
attenuo audit prune --before 2026-08-01T00:00:00Z --archive /mnt/archive/attenuo-0001.jsonl
attenuo audit prune --through 1000000 --archive ./a.jsonl --jwks audit-keys.json
attenuo audit prune --before 2026-08-01T00:00:00Z --dry-run
```

The command runs these steps, and stops at the first that fails:

1. Plan: `GET /admin/audit/prune/plan?before=` (or `?through=`). The server answers the largest boundary its guards allow at or below the request. With `--dry-run` the plan is printed and the command stops. With `prune = "auto"` the printed plan also names the automatic prune's settings (and its `archive_dir`, if any) and its last run. When nothing can be pruned, the plan and the guard that limited it are printed and the command exits 2.
2. Export `from..=through` to a temporary file next to `--archive` (`.<name>.partial-<pid>-<random>`), created with mode 0600 on Unix and flushed to disk. An `--archive` that exists is refused before anything is exported. The plan must name the checkpoint's hash; a plan without it is an error.
3. Verify the file strictly with the keys of the audit log (`--jwks`, else `/.well-known/attenuo-audit-keys.json` from `--server`), as `audit verify --file` does, and check that it is the plan's range, that it starts where the log now starts, that its last entry is the one the plan's checkpoint signs, and, when it does not start at seq 1, that its header anchor is the server's newest anchor. A file that does not pass is removed, and the command exits 2.
4. Move the file to `--archive` (with a hard link, so a file that appeared meanwhile is never overwritten; where hard links are not supported, with `renameat2(RENAME_NOREPLACE)` on Linux or `renameatx_np(RENAME_EXCL)` on macOS, and on other systems the command stops with an error and keeps the verified temporary file), sync the directory (a directory that cannot be synced stops the command before the request), and take the SHA-256 of its bytes. The archive keeps mode 0600.
5. `POST /admin/audit/prune {"through": B, "archive_sha256": "<digest>", "from": F, "through_hash": "<hash>"}`, with the archive's first seq and its last entry hash. The server refuses (`prune_archive_mismatch`) unless `from` is the first retained seq and `through_hash` is the entry hash at `B`, so a prune can never remove entries that are not in the archive. It signs the digest into the prune anchor.
6. Check the anchor the server answers against the archive: its signature against the keys, `through_seq` and `through_hash` against the archive's last entry, `archive_sha256` against the digest, and `previous_through_seq` against the archive's header anchor (or null for an archive from seq 1). A mismatch prints `PRUNE COMMITTED, BUT THE ANCHOR DOES NOT MATCH THE ARCHIVE` with each problem and exits 2: the prune was committed, so keep the archive and the server's answer and check the log.
7. Print the prune record's seq, the anchor (boundary and hash, prune record hash, previous boundary, digest, time and key), the checkpoints before and after, whether the sink has delivered the anchor, and that the rows are being deleted in the background.

Nothing on the server changes before step 5, so a failure or a crash at any earlier step leaves the log as it was (at most a `.partial-` file is left behind, which you can delete). If step 5 fails or is refused, the archive is kept and the command says how to repeat: `attenuo audit prune --archive <PATH> --reuse-archive` verifies the file again and sends the same request (after `prune_conflict`, `prune_archive_mismatch` or `audit_pruned` it says the same request would be refused again instead). Before sending, `--reuse-archive` reads the server's newest anchor (`GET /admin/audit/anchors?limit=1`) and applies the checks of step 3 to it: the archive must start right after that anchor (or at seq 1 when there is none), and its header anchor must be that anchor. An archive the log has already been pruned past is refused with nothing sent. When the newest anchor is the archive's own prune (a repeat after a success the command did not see), its `through_hash` and `archive_sha256` must be the archive's, and the request is sent again: the server answers the same anchor with `already pruned` and writes nothing.

| Option | Meaning |
| --- | --- |
| `--before <TIME>` | Prune entries older than this RFC 3339 time, up to the newest checkpoint that is. Not with `--through`. |
| `--through <SEQ>` | Prune at most through this seq; the boundary is the newest checkpoint the guards allow at or below it. With `--reuse-archive`, it must equal the archive's last seq. |
| `--archive <PATH>` | Where to write the archive, with mode 0600 on Unix. Refused if the file exists. Required unless `--dry-run`. Keep it off the host: after the prune it is the only copy of those entries. |
| `--jwks <PATH>` | A file with the keys of the audit log to verify the archive with, as for [`audit verify`](#audit-verify). Without it, the keys are fetched from `--server` the same way, which only shows that the archive is consistent with the keys the server publishes. |
| `--dry-run` | Print the plan and stop. Exports and changes nothing. |
| `--reuse-archive` | `--archive` already exists from an earlier run whose request failed: verify it again, check that it starts where the log now starts, take its digest and send the prune for its last seq. Skips the plan. Not with `--before` or `--dry-run`. |

A refusal prints `prune refused: <code>: <detail>` and exits 2. The codes are `prune_disabled`, `prune_not_at_checkpoint`, `prune_too_recent`, `prune_too_large` (Postgres only: the boundary is past what one prune may delete), `prune_live_run`, `sink_behind`, `export_behind` (an `[[audit.export]]` sink has not delivered the records through the boundary), `prune_in_progress`, `prune_conflict` (the same boundary was pruned with another digest), `prune_archive_mismatch` (the archive does not start at the log's first retained entry, or does not end at the entry hash at the boundary) and `audit_pruned` (the boundary is below the log's start). Any other failure exits 1, as text on stderr.

With `--json` every answer is one object on stdout with `ok`:

- success: `{ok: true, plan, archive: {path, sha256, entries, from, through}, prune}`, where `prune` is the server's answer `{prune_seq, pruned_through, anchor, checkpoint_before, checkpoint_after, deleting, shipped, already}` (`plan` is null with `--reuse-archive`);
- `--dry-run`: `{ok: true, plan}`; nothing can be pruned: `{ok: false, plan}`;
- a refusal: `{ok: false, refused: {code, detail}}`;
- an archive that does not verify or does not fit: `{ok: false, archive_problems: [...]}` (with `plan` when there was one);
- a committed prune whose anchor does not match: `{ok: false, committed: true, anchor_problems: [...], archive, prune}`.

The database file does not shrink after a prune: SQLite reuses the freed pages for new entries. To make it smaller, stop the server and run [`audit compact`](#audit-compact---db-path). See [Bounding the audit log](../guides/deploying.md#bounding-the-audit-log).

### `audit backup --db <PATH> --out <PATH>`

```sh
attenuo audit backup --db /var/lib/attenuo/attenuo.sqlite --out /backups/attenuo-2026-11-29.sqlite
```

Since 0.3.0. Copy the server's SQLite file to a new file while the server runs. It reads the file named by `--db` directly, so run it on the server's host (or in its pod) as the user the server runs as. It talks to no server and needs no token. Use the same attenuo version as the server.

The steps:

1. Refuse when `--out` is one of the database's own files (`same_file`): the file itself, its `-wal`, `-shm` or `-journal`, or the writer's `.lock`, also through another spelling of the directory (`./`, `..`, a symbolic link, a bind mount) or another ASCII case of the name. Refuse when `--out` exists (`out_exists`) or its directory does not (`no_directory`). The copy is never written over a file. Remove `.<name>.partial-<pid>` files (and their `-journal`, `-wal`, `-shm`) that an earlier backup to the same name left when its process died (Linux only: elsewhere they are left for you to remove).
2. Open the database without creating it, as a reader only (`query_only`, and no WAL checkpoint when it closes). In WAL mode a reader does not block the server.
3. Refuse a file whose schema version is not the one this attenuo reads (`schema_version`), or that is not an attenuo file (`not_attenuo`).
4. In one read transaction: read the schema version, the entry count and the chain head, and copy every page with SQLite's online backup API. The copy is that one snapshot, whatever the server commits meanwhile. Nothing else runs inside the transaction, so it lasts as long as the page copy.
5. Switch the copy out of WAL mode, so it is one file with no `-wal`. Run `PRAGMA integrity_check` on it, and check that its schema version, entry count and chain head are those of step 4, or the copy is deleted. Then record the copy's state: every hash chain walked without keys (the default one, and in a store with tenancy on the platform chain and each tenant's), the newest anchor and checkpoint, and the row count and a SHA-256 of each table. Check without keys that every stored checkpoint and anchor, of every chain, fits the entries of its chain: a checkpoint's seq is at or below the head and its `head_hash` is the entry hash at that seq; after a prune, the newest anchor's checkpoint names its `through_hash`, its prune record is the entry it names, and each anchor names the one before it. Check that every run's span count (`run_span_counts`) equals the rows of its span index. **The signatures are not checked**: only `attenuo audit verify` has the keys. Run it against the server next to each backup.
6. Mark the copy as a backup (not in any release yet), so that the first server started on it ends the access in it ([`audit restore-mark`](#audit-restore-mark---db-path)). The mark is one row in `audit_meta`, written after the state of step 5 was recorded, and the report does not count it.
7. Flush the copy to disk with mode `0600`, put it at `--out`, and flush the directory. A backup that is killed before this leaves only its partial file.

| Flag | Meaning |
|---|---|
| `--db <PATH>` | Required. The database file (`[audit] sqlite_path`). It is never created. |
| `--out <PATH>` | Required. The new file. Refused if it exists. |

It prints the path, the size, the SHA-256 of the copy, the schema version, the entry count and head, the newest signed checkpoint, the lease, approval and audit export cursor counts, whether the hash chain verifies, whether the checkpoints fit, and whether the span counts fit. When the file holds other chains than the default one, it prints how many there are and whether each verifies. With `--json`: `{ok, source, out, bytes, sha256, schema_version, entries, head_seq, head_hash, pruned_through, newest_checkpoint: {seq, head_hash} | null, chain, tenant_chains: [{tenant, chain}], checkpoint_problems: [...], span_count_problems: [{chain_id, counted, recorded, recorded_unreadable}], removed_partials: [...], tables: [{name, rows}]}`. `newest_checkpoint` is `null` when there is none, and when the newest one does not read (`checkpoint_problems` names it then). `tenant_chains` has one entry for each chain but the default one, by name: a tenant's name, or `platform` for the platform chain; its `chain` has the members of `chain`. `ok` is true when every chain verifies and `checkpoint_problems` and `span_count_problems` are empty. An entry of `checkpoint_problems` about another chain than the default one starts with that chain (``tenant `acme`: `` or `the platform: `). A copy whose span counts do not fit is kept and the exit status is 2, as for checkpoints that do not fit. When the span counts are its only problem the copy is usable, and the command says so: a server that opens it recounts them from the copy's own span index and logs an error for each run.

It does not copy the issuer key, the config, the policy or TLS files, and with tenancy on it copies neither the tenants' directories nor the platform's and the tenants' keys (`[tenancy] directory` and `keys_directory`).

It works the same on a file that tenancy was turned on for ([`store enable-tenancy`](#store-enable-tenancy)). The copy holds every tenant's chain and the platform chain, and stays marked: only a server with `[tenancy] enabled = true` starts on it.

While the pages are copied, the server's WAL cannot be checkpointed past the snapshot, so the `-wal` file grows for that long. Under heavy load it can reach the writer's backstop (128 MiB of WAL), and then audit appends wait for the copy to end ([Backup and restore](../guides/backup-restore.md#taking-a-backup)). How to restore, and what a restore of an older copy brings back, is in [Backup and restore](../guides/backup-restore.md).

Exit status:

- 0 when the copy was written, each of its hash chains verifies, its checkpoints and anchors fit its entries, and its span counts fit. This is not a full verification: the signatures are checked only by `audit verify`.
- 2 on a refusal, printed as `backup refused: <code>: <detail>` on stderr (`{ok: false, refused: {code, detail}}`). Nothing was written. The codes are `out_exists`, `no_directory`, `same_file`, `schema_version` (also for a file whose `min_reader_version` is above the record format this build reads) and `not_attenuo`.
- 2 when the copy did not match the snapshot (`{ok: false, copy_mismatch: [...]}`). The copy was deleted.
- 2 when the copy was written but a hash chain of the snapshot does not verify, or a stored checkpoint or anchor does not fit the entries (`ok: false` in the report). Each problem is on stderr: `THE HASH CHAIN OF THIS SNAPSHOT DOES NOT VERIFY` for the default chain, `THE HASH CHAIN OF <chain> IN THIS SNAPSHOT DOES NOT VERIFY` for another one (``TENANT `acme` `` or `THE PLATFORM`), and `CHECKPOINT DOES NOT FIT: ...`. The copy is kept as evidence. Do not restore it as a good state.
- 1 on any other error, such as a missing file. When the error comes after the copy was put at `--out` (reading it back for its digest, or flushing its directory), the message says so, and the complete copy is left there; check it with `audit verify --file` after an export, or take the backup again.

### `audit restore-mark --db <PATH>`

```sh
attenuo audit restore-mark --db /var/lib/attenuo/attenuo.sqlite
attenuo audit restore-mark --db /var/lib/attenuo/attenuo.sqlite --end-access
```

Not in any release yet. Show the mark of a restored backup in the server's SQLite file, and set or change it. Offline: stop every server on the file first. It talks to no server and needs no token.

`audit backup` marks each copy it writes. The first server that starts on a marked file revokes every lease in it, ends every console session, deletes every sign-in of a user at a tool (`user_connections`, which no server stores yet), records that in the audit log and removes the mark, because a restored file does not know what was ended after the backup ([The mark of a backup](../guides/backup-restore.md#the-mark-of-a-backup)). Use this command for a copy without a mark, for a copy whose access the server should keep, and to take that back.

| Flag | Meaning |
|---|---|
| `--db <PATH>` | Required. The database file (`[audit] sqlite_path`). It is never created. |
| `--end-access` | Set the mark: the next server ends the access in the file. For a file you restored from a copy that `audit backup` of this version did not make, or from one on which somebody ran `--keep-access`. Every import refuses the file until a server has done that, a dry run too. |
| `--keep-access` | The next server keeps the leases, the console sessions and the users' sign-ins at tools of a marked file, and records that. Only for a copy that lost nothing: the server was stopped before the backup and did not run again. `store import` then takes the file, with its leases as they are. |

Without either flag it changes nothing. The two do not go together. The command takes the server's lock file (`<PATH>.lock`), so it refuses while a server runs on the file. Run it as the server's user, because it makes that lock file when there is none. The file can have an older schema version: the mark stays when the server migrates it. It changes nothing but the mark, and writes no audit entry itself. If you mark a file again (`--end-access`) before a server wrote the record of an earlier ending, one record is written for both.

It prints when the backup was taken, the audit log's head in it, and what the next server will do. With `--json`: `{ok, path, access, changed, taken_at, head_seq, head_hash, ended: {at, leases, console_sessions, user_connections} | null}`. `access` is `no_mark`, `end`, `keep`, or `ended`: a server ended the access and could not write its record yet, and the next one writes it. `taken_at`, `head_seq` and `head_hash` can be `null`.

Exit status:

- 0 when it did what you asked. A file without a mark is no error.
- 2 on a refusal, printed as `refused: <code>: <detail>` on stderr (`{ok: false, refused: {code, detail}}`). The file was not changed. The codes are `in_use`, and `nothing_to_keep` for `--keep-access` on a file that has no mark or whose access a server ended already.
- 1 on any other error, such as a missing file or one that is not an attenuo database.

### `audit compact --db <PATH>`

```sh
attenuo audit compact --db /var/lib/attenuo/attenuo.sqlite --dry-run
attenuo audit compact --db /var/lib/attenuo/attenuo.sqlite
```

Shrink the server's SQLite file after a prune. Offline: stop the server first and take a backup. It works on the file named by `--db` (the server's `[audit] sqlite_path`), talks to no server and needs no token. Use the same attenuo version as the server.

The steps:

1. Refuse a file on a network filesystem. It always refuses one, even when the server's config sets `[audit] allow_network_filesystem = true`. When the filesystem type cannot be read (the probe fails, or the platform is not Linux, Android, macOS or iOS), it goes ahead, as the server does.
2. Take the server's lock file (`<PATH>.lock`) and SQLite's exclusive lock on the file, waiting at most 2 seconds. Either one held elsewhere is a refusal: `the database is in use; stop the server first`. A running server holds the lock file even when idle. In WAL mode any other connection that has read the file holds a SQLite lock until it closes, so a `sqlite3` shell with the file open is seen too. Not seen: a connection that was opened but has read nothing yet, and a connection opened with SQLite's `nolock=1` or `immutable=1`, which take no locks at all.
3. Refuse a file that is not in WAL mode. The server always leaves its file in WAL mode, and the lock check of step 2 relies on it.
4. Check the file: `PRAGMA integrity_check` must answer `ok`, the schema version must be the one this attenuo reads (nothing is migrated here), every hash chain must verify (the default one, the platform's and each tenant's, walked from its newest anchor without keys, as the server's unsigned verify does; the refusal names the chain), and no table may be one whose rowids `VACUUM` could change or that hides every name of its rowid. Record the size, the free pages, `application_id`, `auto_vacuum`, `encoding`, `journal_mode`, the page size, the entry count, the chain head, the prune marker, the newest anchor and a SHA-256 of every row of every table (with its rowid) and of the schema.
5. Check the free space. `VACUUM` writes a copy of the live data (the file less its free pages) in SQLite's temporary directory (`SQLITE_TMPDIR`, else `TMPDIR`, else `/var/tmp`, `/usr/tmp` or `/tmp`) and again into the WAL next to the file. Each needs that much plus 2% and 16 MiB, twice that when both are on one filesystem.
6. With `--dry-run`, print what would be freed and stop.
7. Run `VACUUM`, then `PRAGMA wal_checkpoint(TRUNCATE)`, which must copy every WAL frame into the file, so the size on disk drops.
8. Check again: everything recorded in step 4, except the size and the free pages, must be the same.

| Flag | Meaning |
|---|---|
| `--db <PATH>` | Required. The database file. It is never created. |
| `--dry-run` | Steps 1 to 6 only. |

"Changes nothing" (a dry run, a refusal) is about the database file and its `-wal` file: they keep every byte. The lock file `<PATH>.lock` may be created, and this command's pid written into it, as the server does when it starts. When a symbolic link, a file with a second name (a hard link, counted on Unix only) or anything but a regular file is in the place of the lock file, or of SQLite's `<PATH>-wal`, `<PATH>-shm` or `<PATH>-journal`, every command that opens the database file stops with an error (exit code 1) and leaves what is there as it is. (`audit backup` does not use the lock file and looks at the other three only.) Names are counted when the file is opened, so only the account that runs the server or the command should be able to write in its directory ([config](config.md#single-writer-fence)).

It prints the size before and after, the bytes given back, the entry count and the head seq, and the free space it asked for. A dry run prints `would return: at least N bytes (the free pages)`, plus the size of the `-wal` file, which a real run also empties. With `--json`: `{ok: true, dry_run, path, size_before, size_after, wal_bytes_before, bytes_returned, free_bytes_before, free_bytes_after, entries, head_seq, head_hash, pruned_through, schema_version, space}`, sizes in bytes (`size_before` and `size_after` count the database file and its `-wal`), `free_bytes_after` null for a dry run.

Exit status:

- 0 on success.
- 2 on a refusal, printed as `compact refused: <code>: <detail>` on stderr (with `--json`, `{ok: false, refused: {code, detail}}` on stdout). The database and its WAL were not changed. The codes are `in_use`, `network_filesystem`, `not_wal`, `integrity`, `schema_version` (also for a file whose `min_reader_version` is above the record format this build reads), `not_attenuo`, `rowid_unsafe`, `chain_broken` and `disk_space`.
- 3 when `VACUUM` rewrote the file and then the check failed: either something differs, printed as `COMPACTED, BUT THE CHECK AFTER VACUUM FAILED:` and the differences (`{ok: false, post_check_failed: [...]}`), or a step after `VACUUM` failed, so the file could not be checked, printed as `COMPACTED, BUT THE FILE COULD NOT BE CHECKED: ...` (`{ok: false, unverified: "..."}`). Do not start the server on the file; restore the backup.
- 1 on any other error, such as a missing file. These happen before `VACUUM` commits; if `VACUUM` itself fails, SQLite rolls it back.

It works the same on a file that tenancy was turned on for: the file keeps every chain and its mark, and the server with tenancy on goes on with it.

It writes no audit entry: it changes no row, and the server is not running to write one. The archive, the checkpoints and the anchors are not affected.

### `audit single-writer --db <PATH>`

```sh
attenuo audit single-writer --db /var/lib/attenuo/attenuo.sqlite
attenuo audit single-writer --db /var/lib/attenuo/attenuo.sqlite --acknowledge-head-seq 1042
```

Since 0.3.0. Show the single-writer latch marker of the server's SQLite file, and acknowledge it ([ADR-0038](../decisions/0038-single-writer-latch.md)). Offline: stop every server on the file first. It talks to no server and needs no token.

A server that finds another process's write in its audit log latches: it appends nothing more and writes a marker into the file (an `audit_meta` row), so that it starts latched again after a restart. This command prints the marker: when the latch closed, the head the server had written last (seq and entry hash), the head it found instead, the head now, how many rows lie after the server's head, and the first 100 of them (seq, time, kind, tool, decision, entry hash). When the row at the server's head no longer has its hash, it says that the head moved back or its row was replaced. Every text read from the file is printed with its control characters escaped.

With `--acknowledge-head-seq` set to the head seq now (the `head now` line), it replaces the marker with an acknowledgement: the marker's contents, the head seq and hash now, and the time, in the `audit_meta` row `single_writer_acknowledged`. Any other seq is refused and changes nothing, so rows the other writer added after the latch are named too. The next server writes the acknowledgement into the audit log as its first record (kind `admin`, tool `admin.audit.single_writer.acknowledge`, with a `single_writer` member naming both heads and the acknowledged head), goes on from that head, and signs the other writer's rows with its key; it signs and prunes nothing of that chain before that record is in. Do that only after the other writer is found and stopped and a copy of the file was verified ([When another process writes to the audit log](../guides/deploying.md#when-another-process-writes-to-the-audit-log)).

A marker can name a tenant's chain, or the platform chain as `platform` (`chain:` in the text, `chain` in the JSON), when the head the latch found moved was that chain's rather than the default chain's. Only a server with tenancy on writes such a marker, and the command shows and acknowledges it on that server's file as on any other. For it, `head now` and the rows after the server's head are that chain's, and `--acknowledge-head-seq` takes that chain's head seq. The acknowledgement names the chain, and the next server writes its record into that chain, not the default chain: the record's `single_writer` member then has `chain` too.

A marker row that does not parse (planted or damaged) keeps a server from starting. The command shows its text, and removes it only with `--acknowledge-unreadable` as well; the record then carries the SHA-256 of that text.

The command first checks that the file is an attenuo database, then takes the server's lock file (`<PATH>.lock`), so it refuses while a server runs on the file. It refuses a file whose `min_reader_version` is above the record format this build reads (it may hold records only a newer build reads), and changes nothing then. It changes nothing but the two `audit_meta` rows, and writes no audit entry itself.

| Flag | Meaning |
|---|---|
| `--db <PATH>` | Required. The database file (`[audit] sqlite_path`). It is never created. |
| `--acknowledge-head-seq <SEQ>` | Acknowledge the marker. Must be the head seq now, which the command prints. |
| `--acknowledge-unreadable` | With `--acknowledge-head-seq`: also remove a marker row that does not parse. |

With `--json`: `{ok, path, latched, marker: {expected_seq, expected_hash, found_seq, found_hash, at, chain} | null, unreadable_marker, head_seq, head_hash, rows_after_expected, foreign_rows: [{seq, entry_hash, at, kind, tool, decision}], expected_row_intact, pending_acknowledgements, acknowledgement}`, where `acknowledgement` is `not_asked`, `no_marker`, `wrong_head`, `unreadable_not_named` or `acknowledged`.

Exit status:

- 0 when there is no marker, or it was acknowledged.
- 2 when a marker is left: no `--acknowledge-head-seq`, the wrong seq, or an unreadable marker without `--acknowledge-unreadable`. Also 2 when the file is in use, printed as `refused: in_use: <detail>` on stderr (`{ok: false, refused: {code, detail}}`).
- 1 on any other error, such as a missing file, one that is not an attenuo database, or one whose `min_reader_version` is above what this build reads.

### `store migrate` / `import` / `activate-format`

```sh
attenuo store migrate --url postgres://attenuo_migrate@db.internal/attenuo \
  --password-file /etc/attenuo/pg-migrate.pw --ca-file /etc/attenuo/pg-ca.pem
attenuo store import --url postgres://attenuo_migrate@db.internal/attenuo \
  --password-file /etc/attenuo/pg-migrate.pw --ca-file /etc/attenuo/pg-ca.pem \
  --from /var/lib/attenuo/attenuo.sqlite --jwks /etc/attenuo/audit-keys.json --dry-run
attenuo store activate-format --url postgres://attenuo_migrate@db.internal/attenuo \
  --password-file /etc/attenuo/pg-migrate.pw --ca-file /etc/attenuo/pg-ca.pem --reader-version 1
```

Since 0.3.0. Set up the Postgres store of [ADR-0037](../decisions/0037-postgres-and-high-availability.md) offline: these commands talk to Postgres, never to an attenuo server, and need no token. They exist only in a build with the `postgres` cargo feature (install it with that feature turned on); in any other build each one prints that the build has no Postgres support and exits 1. Log in as the schema's owner, the migration login of the role script (`attenuo_migrate`), never the runtime login: the runtime login cannot change the schema, and `store import` refuses it. The step-by-step guide is [Moving from SQLite to Postgres](../guides/migrate-sqlite-to-postgres.md).

The connection flags, the same for all three:

| Flag | Meaning |
|---|---|
| `--url <URL>` | Required. The database, as `postgres://USER@HOST:PORT/DATABASE` (or a socket directory as the host). A URL with a password is refused and never printed. |
| `--schema <NAME>` | The schema that holds the store. Default `attenuo`. |
| `--password-file <PATH>` | A file holding the password, readable by its owner only. Read for each connection. |
| `--password-env <NAME>` | The environment variable holding the password. Not with `--password-file`. |
| `--ca-file <PATH>` | Use TLS, and trust only these CA certificates (PEM) for the server; its name is checked against the URL's host. Without it, only a socket or a loopback address is accepted, and only a SCRAM password exchange. |
| `--client-cert <PATH>` | With `--client-key` and `--ca-file`: present this client certificate chain (PEM). |
| `--client-key <PATH>` | The client certificate's key (PEM), readable by its owner only. |

No password reaches the output: an error keeps only Postgres's code and message.

#### `store migrate`

Creates the schema when it is missing and brings it to this build's schema version, one step per transaction under an advisory lock, so two runs never migrate at once. When the role `attenuo_runtime` exists it is granted its tables. A schema that a newer attenuo migrated past what this build can run on (its newest step's `compatible_from` is above this build's version) is refused, and nothing is changed. The server never migrates Postgres: run this before the first server starts, and after each upgrade before the new build starts. It does not check whether a server of the older build is still running or holds the lead: stop them all first. It prints `schema S is current (version N)` or `schema S migrated from version M to N`; with `--json`, `{ok, schema, version, migrated_from}`. Exit 0 when the schema is current, 1 on an error.

Each step runs under bounds of its own, whatever the login's or the database's `statement_timeout`: `--step-timeout-seconds <SECONDS>` (default 3600, at most 604800) is the longest one step's statements may run, and the wait for its answer. A step that builds an index reads its table once, so its time grows with the rows of that table. A lock that another session holds on a table the step changes is waited for only the store's `lock_timeout` (5 seconds), and the step then fails with Postgres's lock error and changes nothing: stop the servers first ([Upgrading](../guides/upgrading.md)).

#### `store import`

Copies a stopped server's SQLite file into an empty schema that `store migrate` just made ([ADR-0037 section 12](../decisions/0037-postgres-and-high-availability.md#12-migration-path-for-existing-users)). The file is opened read-only: its bytes and those of its `-wal` never change. The lock file `<PATH>.lock` may be created, as the server does, and SQLite makes an empty `-wal` and `-shm` next to the file when they are missing.

| Flag | Meaning |
|---|---|
| `--from <PATH>` | Required. The SQLite file, the server's `[audit] sqlite_path`. |
| `--jwks <PATH>` | Required. The server's saved `/.well-known/attenuo-audit-keys.json` (from a server before that document, its `/.well-known/jwks.json`), or a JWK Set, with every key that signed the log's checkpoints and anchors, the keys a rotation retired included. |
| `--jwks-dir <DIR>` | For a store tenancy was turned on for: the public keys of each audit chain other than the default, one JWK Set per chain (a saved audit keys document of the chain is one). A file in which an object has a member twice is refused. `<tenant>.json` holds a tenant's keys (retired ones too), `platform.json` the platform chain's, and `<tenant>.source.json` the keys of the store a tenant's chain was imported from (they verify that imported part only). Each chain is verified under its own file and no other; a key listed for two chains (the default chain's `--jwks` included) is refused. Any other `.json` name in the directory is refused; files of other names are not read. A file that holds a private key is refused, and so is a file over 1 MiB or a directory under a key file's name. A symbolic link is followed to the file it names (a secret mounted by an orchestrator is often one); a link to a directory or to nothing is refused. |
| `--config <PATH>` | Not in any release yet. The config file of the servers that will use the schema, read with the `ATTENUO__` variables of this process. Needed when those servers have an `[encryption]` section: it names the key the file's encryption keys are checked with (below). In this version a config with that section is refused (`not_available`), before anything it names is read. Run it as the servers' account and from the directory they start in, since a relative path in the config is read from the current directory. The config is held to the rules that a server's start has for `[encryption]`, and its key service is asked to wrap and unwrap a new key, also when the file holds no keys. A config whose `[store] url` has no address of `--url`'s in it (host and port), or another database name, gives a `warning:` line: the keys were then checked with the key of other servers, unless the two are names of one server, such as a pooler's. So does another `[store] schema` than `--schema`. |
| `--dry-run` | Do every step and every check, then roll the copy back. The schema is left as it was, with no marker. It takes a copy as `audit backup` made it, which a real import refuses (`restored`): a `warning:` line says so, and `not_copied` with `--json`. |
| `--batch-rows <N>` | Rows per insert statement, 1 to 10000. Default 1000. A batch also stops at 8 MiB of values. |

The steps, in order:

1. Open the file read-only under the server's lock file (`<PATH>.lock`): a file a server holds is refused (`in_use`), so is one on a network filesystem. Check it: the schema version is the one this build reads (no migration), `PRAGMA integrity_check` is `ok`, the tables and their columns are exactly the ones this build writes, `audit_meta` holds only keys this build knows and no single-writer latch marker or acknowledgement that is not in the log yet ([ADR-0038](../decisions/0038-single-writer-latch.md)), and no [mark of a backup](#audit-restore-mark---db-path) whose access is still to be ended, or whose ending is not in the log yet (a dry run takes a copy as `audit backup` made it), and every value has its column's type. Everything is read in one read transaction.
2. Read every row once more and refuse a value Postgres cannot hold: a NUL byte in text, a record holding U+0000, a value over 16 MiB, an export cursor past the head, a value a `CHECK` of the Postgres table refuses (a negative counter, a seq of 0, a span count of 0, a blind key not 32 bytes long). The refusal names the table and the row's key.
3. Verify the audit log with `--jwks`: the hash chain (from genesis, or from the newest prune anchor), every checkpoint and every anchor. A log that does not verify is refused (`source_unverified`).
4. Check the target: its schema version is this build's, every audit trigger is there and enabled, its record format is one this build reads, the login is a member of the role that owns the tables (`not_owner` otherwise), every table is one this build knows, and the schema is empty: no row in any table, no node ever led it, the budget keys the migration made.
5. Mark the schema: the `audit_meta` row `import_from_sqlite` with state `pending`, in a transaction of its own. While it is there and not `done`, no server opens the schema, and a node that tries to take the lead refuses. A node that is already waiting as a standby waits for the copy (a takeover waits on rows the copy locks), and once the copy is in, it refuses to lead on it, as its budget keys are not the imported ones: restart such a node.
6. Copy, in one transaction, so it commits whole or not at all: the budget keys, the retained audit rows in seq order a batch at a time (each row checked again by the chain trigger), the checkpoints, the prune anchors, every lease-store table, the DPoP marker, the export cursors. Then, for a store tenancy was turned on for, each other chain (each tenant's and the platform's): its form (`chain_meta`), its rows, checkpoints and anchors, its head; then the tenants' export cursors and names, and last the tenancy markers (`tenancy` and each `tenant_import:<tenant>`). Rows are copied as stored: nothing is hashed or signed again. The anchors' insert trigger of each chain is turned off for the insert of that chain's own anchors only, inside the transaction, and turned on and checked right after; the anchors of a tenant's imported part go in with the trigger on.
7. Check the copy in the same transaction: the digest of every table read back from Postgres equals the source's, the signed verify of the copy gives the same report (for each chain, under that chain's keys), the tenancy state judged from the copy is the source's, every trigger is on, and the file was not changed meanwhile. Then the marker becomes `done` (with who, when, the source's head and a digest of the table digests) and the transaction commits. A dry run rolls back here.

A store tenancy was turned on for holds records of the second record format, which this build reads; a build that reads the first format only refuses such a file (`unknown_schema`). For such a file, step 1 also checks each chain other than the default: its form and genesis, that every row, checkpoint and anchor is of a chain `chain_meta` lists, the anchors of an imported part (done, at or below where the import started the chain), the tenancy marker against the chains as a start judges it, and that each imported chain has its import marker. Step 2 reads each chain's rows too, an export cursor of a tenant past its chain's head, and the time of each tenant name (an RFC 3339 time to the microsecond). Step 1 does not rely on the file's own constraints: it refuses two rows of one key in a tenant table, a tenant compared under another collation than its bytes, a row or checkpoint of a chain at or below its newest anchor's boundary (or at seq 0), which nothing would verify or copy, an imported anchor whose prune record is not past its boundary or that does not name the anchor before it, and a value over 16 MiB in `audit_meta`, in the tenant of a tenant table's row, or in a row the tenancy judge reads. Step 2 also refuses a name whose state is not `served` or `retired`, and a tenant table that holds a row the copy would not take. Step 3 runs each chain's signed verify under its own keys from `--jwks-dir`, and the import marker of each imported chain must name, as its `source_jwks`, the keys of its `<tenant>.source.json`. A verify with no checkpoint rests on the hash chain alone, which anyone who can write the file can make, so a chain that keeps rows and no signed checkpoint is refused (`chain_unsigned`), and so is a record that turned tenancy on that nothing signs (`tenancy_records_unsigned`): the platform chain's first record past that chain's newest checkpoint (only a newest checkpoint at seq 0 leaves it so), or the default chain's past both that chain's newest checkpoint and its newest anchor's boundary. At or below that boundary, the default chain's record is a row the prune left under the anchor: like any such row, it is neither verified nor copied. Run the server on the file until it signs a checkpoint, stop it, then import. Entries after a chain's newest checkpoint are copied, as the default chain's are, with a warning: a tenant's chain whose only checkpoint is at seq 0 passes, all its rows unsigned. A file with the tenancy marker and nothing else (no platform record, no chain) is copied as `pending`, with no signature to check.

**Customer-held encryption keys: not available yet.** This version refuses a file that holds rows of the key tables (`encryption`), with or without a dry run, as it refuses to start a server with `[encryption]`. What follows is built and tested, and becomes available when encryption can be turned on ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md) section 8). The three tables of the keys are copied as stored, with their digests, and so are the sign-ins of users at tools (`user_connections`), sealed records, sealed values and the sealed keys of the run limits: nothing is opened, sealed or hashed again. Before the first write to the schema, in a dry run too, each key is unwrapped with the key encryption key (KEK) of the target's `[encryption]` section (`--config`) and compared with its commitment, and each row with its key's record in the audit chain. The KEK has to be the same one. Its reference (with `backend = "file"` the `key_path`) may be another one than the rows name, as after a move of the key file: the unwrap says whether it is the same key. The key file has to be one the account that runs the import may use: owned by it, or by root and readable by its group, and that is often another account than the server's.

The keys are asked for one after another, with at most 10 seconds for each and at most 10 minutes, and 100 ms more per key, for all of them. Before the first one, a line on stderr says how many keys there are and how long the check can take. The target is not connected to yet, so the command can be stopped then. The file stays locked until the import ends: no server can start on it, and every read is of the state the import started with.

The import also reads each entry and value that can be sealed, without opening it, and refuses (`bad_value`) what a server would refuse whatever its keys are: a damaged envelope, a clear value where every value of the tenant is sealed, keys of the run limits that are not all sealed or all clear, or that are clear although the file says that encryption was turned on for it, encryption keys in a file with no record of that, a tag column that does not fit the value beside it, an audit entry that has the tool of a key record and is none, and a user's sign-in at a tool that is not of the form the table asks for or is there twice. The refusals about keys, each naming the key's id and its tenant where it is about one key:

| Code | What it means |
|---|---|
| `encryption_not_configured` | The file holds keys, and no `--config` is given or that config has no `[encryption]` section. |
| `key_service` | The key that the config names cannot be used now, as a server would find at its start: its file is missing or breaks a rule, or the key service does not answer, or does not wrap keys or give them back. Also when the command cannot be kept out of core dumps. |
| `kek_mismatch` | A row names another backend or key reference than the target's, and the target's KEK does not unwrap its key. The message names both, and the cause: `other_backend`, or one of the next row. |
| `key_not_unwrapped` | The target's KEK does not unwrap a key whose row names the same reference. The message has the cause: `unwrap_refused` (the row was changed, or another key is under that reference), or the KEK itself cannot be used: `key_denied`, `key_not_found`, `key_disabled`. |
| `key_commitment_mismatch` | A key is not the one its row's commitment names, or the row has another commitment than the key's record in the chain. |
| `kek_unavailable` | The keys could not be checked: the key service did not answer (`unavailable`, `timeout`, `bad_response`) or refused attenuo's own credential (`credential_refused`), or it is too slow for the time the check has. The message says how many keys of how many were checked. |
| `too_many_keys` | The three tables of the keys hold more than 256 MiB of rows (some 200,000 usual key rows), which the check holds in memory. |
| `key_row_missing` | A sealed record, a sealed value or a key record names a key that has no row. |
| `key_record_missing` | Something is sealed under a key that has no record in the retained chain. |
| `key_record_mismatch` | Two records of one key in the chain disagree. |
| `encryption_unfinished` | Turning encryption on for the file began and did not end. Run `attenuo store enable-encryption` on it again, then import it. |

It prints the source's size, the schema version, the head, the prune boundary, the verify report, the bytes copied and the time the copy took, each table with its rows and SHA-256 digest, the leases (active, expired, revoked, and those that expire within the copy's time from now), and what is not carried over. When entries after the last checkpoint are not signed, a `warning:` line says how many: they are copied as they are, and the first leader signs them. For a store tenancy was turned on for, it also prints the tenancy state and the markers copied, and one line per chain other than the default with its verify report, followed by a `warning:` line when that chain's newest entries are not signed by a checkpoint. With `--json`: `{ok: true, source, source_bytes, dry_run, schema, schema_version, head, pruned_through, verify, tables: [{table, rows, sha256}], bytes_copied, dpop_max_iat, copy_millis, leases: {active, expired, expire_within_estimate, revoked}, not_copied, chains: [{tenant, genesis_version, base_seq, v2_from_seq, head, pruned_through, verify}], tenancy, markers, config_lines}` (`tenancy` is `pending`, `enabled` or null; `config_lines` are the `[tenancy.imports.<tenant>]` lines that pin the import markers copied, empty when there are none).

Exit status:

- 0 when the copy committed, or the dry run passed.
- 2 on a refusal, printed as `import refused: <code>: <detail>` on stderr (`{ok: false, refused: {code, detail}}` with `--json`). Nothing was written to the schema. The codes are `not_a_file`, `opened_copy` (the file is an opened copy of `audit export --open`, which is no store and no evidence), `network_filesystem`, `in_use`, `not_attenuo`, `schema_version`, `integrity`, `unknown_schema`, `latched`, `restored` (the file is a copy made by `attenuo audit backup`, or was marked with [`audit restore-mark --end-access`](#audit-restore-mark---db-path), and no server has ended its old access yet; or a server ended it and could not record that yet. A dry run takes a copy as `audit backup` made it; a real import takes it after `audit restore-mark --keep-access`), `bad_value`, `tail_ahead` (an entry after the last checkpoint timed more than 10 minutes ahead of this host's clock), `source_unverified` (also: the signed verify of a chain other than the default fails under its own keys), `keys_missing` (a chain other than the default has no JWK Set in `--jwks-dir`, or its JWK Set lacks a key that signed it; the file to add is named), `key_shared` (a key is given for two chains), `jwks_invalid` (a file of `--jwks-dir` does not read, is a directory or a link to one, is over 1 MiB, is not a JWK Set of Ed25519 keys, or its name is not a chain's), `jwks_private` (a file of `--jwks-dir` holds a private key), `tenant_rows_without_tenancy` (the file holds a `chain_meta` row, or a tenant's export cursor or name, but no tenancy marker; a row of a chain `chain_meta` does not list is `bad_value` first), `chain_unsigned` (a chain other than the default keeps rows and no signed checkpoint), `tenancy_records_unsigned` (a record that turned tenancy on is past its chain's newest checkpoint, and the default chain's record past its newest anchor's boundary too), `tenancy_marker_mismatch` (the tenancy marker does not parse, does not match the chains' records, or `min_reader_version` is below the second record format), `tenancy_records_mismatch` (the records that turned tenancy on are not where the marker says), `tenant_import_unrecorded` (a tenant's chain was imported but has no import marker), `tenant_import_mismatch` (an import marker names no imported chain, is not a JSON object of at most 64 KiB, or does not name the keys of `<tenant>.source.json`), `encryption` (the file holds a row of the customer-held key tables or a user's sign-in at a tool (`user_connections`, which no server writes yet), or an export cursor, the default chain's or a tenant's, whose blind key is wrapped; this version does not import them), `config_invalid` (the config of `--config` does not read, has a value or an `ATTENUO__` variable that is refused, breaks a rule for `[encryption]`, or is not one of a Postgres store), `not_available` (it has an `[encryption]` section), `not_owner`, `not_empty` and `place_unreadable` (the source holds users' sign-ins at tools, and the login may not read the system identifier of the Postgres cluster, so the import could not note [where it wrote them](../guides/backup-restore.md#users-sign-ins-at-tools-in-a-restored-database); the message has the `GRANT`. This version refuses such a source with `encryption` first).
- 3 when the copy failed after step 5, printed as `THE IMPORT DID NOT FINISH: ...` (`{ok: false, unfinished, code}`). `code` is `source_changed` (the file changed meanwhile), `copy_differs` (the copy read back differs), or null for a fault such as a lost connection. The schema holds only the marker, and no server starts on it. Run the import again (it starts over), or drop the schema and migrate it again. When a check refused during the copy (a `code` that is not null), the answer also has `refused: {code, detail}`, and the advice is to fix what the refusal names and run the import again: a new schema would not help.
- 4 when the copy's `COMMIT` was not confirmed, printed as `THE IMPORT'S COMMIT WAS NOT CONFIRMED: ...` (`{ok: false, not_confirmed, committed}`): its answer was lost, or it came back with Postgres's warning that the wait for a synchronous standby was cancelled. The import then reads the marker on a new connection. `committed` true: the whole copy is in the schema (the marker is `done`), but with synchronous replication it may not have reached the standby; check that the standby holds the marker as `done` before a server starts, or drop the schema and start over. The marker is read only once the copy's transaction is over: a commit that did not answer in time may still be waiting on the server for a synchronous standby, and may still commit, while the marker reads `pending` to everyone else. `committed` null: the marker could not be read, or the copy's transaction was still open, so the copy may or may not be there and may still commit. Do not run the import again or start a server yet: wait until no session of the import is left in `pg_stat_activity`, then read the marker `import_from_sqlite` in the schema's `audit_meta`. When the marker, read after the copy's transaction ended, shows the copy did not commit, the exit is 3 as above.
- 1 on any other error, before anything was written.

#### `store activate-format`

| Flag | Meaning |
|---|---|
| `--reader-version <N>` | Required. The record format version every node must read. |

Raises the schema's `min_reader_version` to `N` (ADR-0037 section 9). A node whose build reads a lower version refuses the schema from then on, at start and at a takeover. Run it only after every node runs a build that reads `N`. The version never goes down: a lower `N` is refused. `N` = 2 is the format tenancy needs, and [`store enable-tenancy`](#store-enable-tenancy) is what activates it, together with the marker it writes: a schema without that marker is refused here. `N` above what this build reads, or 0, is refused; the same `N` changes nothing. It refuses a schema this build does not run on and one whose import did not finish. It prints the version before and after; with `--json`, `{ok, schema, min_reader_version_before, min_reader_version, this_build_reads}`. Exit 0 when the version is set (or already was), 1 on an error.

### `store enable-tenancy`

Marks a store for tenancy. Multi-tenancy is experimental, off unless you configure it, on main and not in a release yet. The steps around the command are in the guide [Turning tenancy on](../guides/turning-tenancy-on.md).

```sh
attenuo store enable-tenancy --db /var/lib/attenuo/audit.sqlite --operator ops --dry-run
attenuo store enable-tenancy --db /var/lib/attenuo/audit.sqlite --operator ops --acknowledge-no-way-back
attenuo store enable-tenancy --url postgres://attenuo_migrate@db.internal/attenuo --schema attenuo \
  --password-file /etc/attenuo/pg-migrate.pw --ca-file /etc/attenuo/pg-ca.pem \
  --operator ops --acknowledge-no-way-back
```

| Flag | Meaning |
|---|---|
| `--db <PATH>` | The stopped server's SQLite file (`[audit] sqlite_path`). Not with `--url`. |
| `--url <URL>` | The Postgres database URL, without a password, as for `store migrate`. Log in as the schema's owner (`attenuo_migrate`). Needs a build with Postgres support; `--db` does not. |
| `--schema <NAME>` | The Postgres schema that holds the store. Default `attenuo`; only with `--url`. |
| `--password-file <PATH>`, `--password-env <NAME>`, `--ca-file <PATH>`, `--client-cert <PATH>`, `--client-key <PATH>` | The Postgres connection, as for [`store migrate`](#store-migrate--import--activate-format). Only with `--url`. |
| `--operator <NAME>` | Required. Who turns tenancy on: 1 to 64 characters of `a-z`, `0-9`, `.`, `_` and `-`. Recorded in the marker and in the two records the first server writes. |
| `--acknowledge-no-way-back` | Says that you know tenancy cannot be turned off again for this store. A run without `--dry-run` is refused (`not_acknowledged`) without it, before the store is opened. Not with `--dry-run`. |
| `--dry-run` | Make every check and write nothing to the store. On SQLite the lock file beside the database (`<file>.lock`) gets this process's id, as for every command that takes it, and empty `-wal` and `-shm` files can stay. |

Run it with every server stopped, on a store you have just backed up: a backup made before is the only way back. The command does not read the server's config. A server whose issuer key is in Google Cloud KMS ([`[issuer.gcp_kms]`](config.md#issuergcp_kms)) or in an HSM ([`[issuer.pkcs11]`](config.md#issuerpkcs11)) cannot have tenancy on yet, and after this step it cannot start with tenancy off either: move the issuer key to a file or to Vault first. The command never migrates the store. On Postgres it sees a node that leads, but not a standby: stop those yourself.

**What it checks.** Each check that fails is a refusal with its code; nothing is written.

| Code | Refused when |
|---|---|
| `not_acknowledged` | The run is not a dry run and `--acknowledge-no-way-back` is missing. |
| `operator_invalid` | `--operator` is not a name it takes. |
| `not_owner` | Postgres: the login does not have the rights of the role that owns the schema's tables: it is no member of that role, it is one that does not inherit its rights, or it may not use the schema. The detail names the login. |
| `network_filesystem` | SQLite: the file is on a network filesystem, where its lock cannot show that no server has it open. Also with `[audit] allow_network_filesystem = true` in the server's config. When the filesystem type cannot be read, the command goes on. |
| `in_use` | A server runs on the file. On Postgres, a node holds the leader lease, or another session holds the migration's lock (`store migrate` or another offline store command, or a pooler that kept the lock of an earlier run), or still holds the cluster's digests in force or the lease's row when the wait for them reaches the store's lock timeout, or a node changed the lease during that wait. |
| `session_moved` | Postgres: the command's statements ran on more than one server session. It needs one of its own: a direct connection, or a pooler in session mode, not one in transaction mode. It is answered when the transaction's session does not hold the lock the command took, when a session does not have the search path the command set, and when the server answers `26000` (a prepared statement is not there) or `42P05` (it is there already) before the commit; no other error is reported as this one. Such a pooler can keep the command's lock after the run, and the next run then answers `in_use`: make the pooler close its server connections (PgBouncer: `RECONNECT`). |
| `schema_not_current` | The store is not at this build's schema version, or needs a build that reads a later record format. For SQLite, start this build's server once and stop it; for Postgres, run `store migrate`. |
| `import_pending` | Postgres: a `store import` into the schema did not finish. |
| `latched` | SQLite: the single-writer latch closed on the file ([`audit single-writer`](#audit-single-writer---db-path)). |
| `tenant_rows` | The store holds a tenant chain but no tenancy marker. |
| `prune_unfinished` | Postgres: a prune of the audit log began to delete rows and did not finish. Start the server, without tenancy, until it has finished the prune (the anchor's `state` is `done`), and stop it. |
| `chain_broken` | The audit log does not verify by hash, from its first entry or its last prune on (on Postgres, its last finished prune), to its newest entry. |
| `tenant_rows_without_tenancy`, `tenancy_marker_mismatch`, `tenancy_records_mismatch` | What the store holds of tenancy does not agree with itself: it was changed outside attenuo. |

**What it writes.** In one transaction, the tenancy marker (who ran the command, when, the head of the audit log, and the ids of the two records to come) and the store's `min_reader_version`, raised to 2: an older build refuses the store from then on. The state is then `pending`. The first server that starts with `[tenancy] enabled = true` (on Postgres, the first node that takes the lead) makes the platform chain's key when it is kept in files, and writes the two records: the first one of the platform chain, which names the platform key's `kid`, and one in the default chain. The state is then `enabled`. Run on a store that is `pending` or `enabled` already, with every server stopped, the command reports what it finds, writes nothing and exits 0.

**How long it takes.** A dry run and a real run each read the whole audit log since its last prune. On Postgres each page of 1,000 entries may take 60 s (or the connection's own limit, if that is longer), and there is no limit on the whole. Meanwhile the command holds the migration's lock, and a real run also holds the row of the leader lease and keeps new digests from being recorded: no node can take the lead and no `store migrate` can run until it ends. A dry run first shows how long that is.

**The report.** The text says what was checked, what was written and what to do next. With `--json`:

| Field | Meaning |
|---|---|
| `ok` | `true`. |
| `store` | `{"kind": "sqlite", "path": "..."}` or `{"kind": "postgres", "schema": "..."}`. |
| `dry_run` | Whether `--dry-run` was given. |
| `written` | Whether this run wrote the marker. |
| `state` | `not_enabled` (a dry run that passed), `pending` or `enabled`, as the store is after the run. |
| `checks_passed` | The codes above whose checks the store passed. A store that already has a marker is held to fewer of them. |
| `marker` | `null` without a marker, else `sha256` (the digest of the marker as stored, which both records carry), `operator`, `at`, `min_reader_version_before`, `min_reader_version`, `default_head_seq` (the audit log's head when the store was marked) and `digests_in_force` (Postgres: the `epoch` and `seq` of the newest record of the cluster's digests at that time, else `null`). |
| `records` | `null` without a marker, else `platform` with `id`, `written` and `kid` (the platform key's id, `null` while the record is not there), and `default` with `id` and `written`. |
| `next_steps` | What to do next, in order, as sentences for a person. Their wording may change. |

A refusal is `{"ok": false, "refused": {"code": "...", "detail": "..."}}`. A commit that failed, or whose answer was lost, is `{"ok": false, "not_confirmed": "..."}`: start no server, and run the command again; it reads the marker. A text that comes from the store is escaped and cut.

| Exit | Meaning |
|---|---|
| 0 | The store was marked, was `pending` or `enabled` already, or passed a dry run. |
| 1 | Any other error: the store cannot be read, the database does not answer, or `--url` in a build without Postgres support. A usage error too, and a report that could not be printed: the store may be marked then, and running the command again says so. |
| 2 | A check refused; nothing was written. |
| 4 | The commit was not confirmed: the store may or may not be marked. |

### `store enable-encryption`

Not available yet. In this release the command checks nothing and writes nothing, in every build (with or without Postgres support): it prints the refusal `not_available` and exits 2, whatever the config holds. With `--json` it prints `{"ok": false, "refused": {"code": "not_available", "detail": "..."}}`. The rest of this section says what it will do: turn encryption with a key you hold on for a store ([ADR-0040](../decisions/0040-customer-held-encryption-keys.md)).

```sh
attenuo store enable-encryption --config /etc/attenuo/attenuo.toml \
  --db /var/lib/attenuo/audit.sqlite --operator ops --dry-run
attenuo store enable-encryption --config /etc/attenuo/attenuo.toml \
  --db /var/lib/attenuo/audit.sqlite --operator ops --acknowledge-no-way-back
attenuo store enable-encryption --config /etc/attenuo/attenuo.toml \
  --url postgres://attenuo_migrate@db.internal/attenuo --schema attenuo \
  --password-file /etc/attenuo/pg-migrate.pw --ca-file /etc/attenuo/pg-ca.pem \
  --operator ops --acknowledge-no-way-back
```

| Flag | Meaning |
|---|---|
| `--config <PATH>` | Required. The servers' config file, with the [`[encryption]`](config.md#encryption) section that names the key. The [environment overrides](config.md#environment-overrides) of this shell apply, as at a server's start, but not to `[encryption]`: the section is read from the file only, and a variable that sets a key of it is an error. The store is the one of `--db` or `--url`, not the one of the file. |
| `--db <PATH>` | The stopped server's SQLite file (`[audit] sqlite_path`). Not with `--url`. |
| `--url <URL>` | The Postgres database URL, without a password, as for `store migrate`. Log in as the schema's owner (`attenuo_migrate`). Needs a build with Postgres support; `--db` does not. |
| `--schema <NAME>` | The Postgres schema that holds the store. Default `attenuo`; only with `--url`. |
| `--password-file <PATH>`, `--password-env <NAME>`, `--ca-file <PATH>`, `--client-cert <PATH>`, `--client-key <PATH>` | The Postgres connection, as for [`store migrate`](#store-migrate--import--activate-format). Only with `--url`. |
| `--operator <NAME>` | Required. Who turns encryption on: 1 to 64 characters of `a-z`, `0-9`, `.`, `_` and `-`. The audit log's record of it names them. |
| `--acknowledge-no-way-back` | Says that you know encryption cannot be turned off again for this store. A run without `--dry-run` is refused (`not_acknowledged`) without it, before anything is opened. Not with `--dry-run`. |
| `--dry-run` | Make every check and write nothing to the store. The lock file beside a SQLite database gets this process's id. |

Run it with every server stopped, on a store you have just backed up, as an account that can read the key: with `backend = "file"` the key file must belong to that account, or to root and be readable by its group. On Postgres it sees a node that leads, but not a standby: stop those yourself.

**What it checks.** Every check is made, also after one that refuses, so one dry run shows all that has to be put right; a store at another schema version is read no further. When one refuses, nothing is written.

| Code | Refused when |
|---|---|
| `not_acknowledged` | The run is not a dry run and `--acknowledge-no-way-back` is missing. |
| `operator_invalid` | `--operator` is not a name it takes. |
| `encryption_section` | The config has no `[encryption]` section, or one that does not hold together. |
| `tenancy_config` | The config has `[tenancy] enabled = true`. Tenants cannot have keys of their own yet. |
| `console_scim_config` | The config has `[admin_ui.scim]`. Console accounts and groups are not stored sealed yet. |
| `key_beside_store` | SQLite: the key file is in the directory of the database, or below it. |
| `key_service` | The key cannot be used: a new key is wrapped, unwrapped and compared. With Vault the Transit key and the rights of the token are checked too, as at a server's start. A key service out of reach is a refusal here, also when it is the keys of an earlier run that could not be checked. |
| `other_key` | An earlier run left keys in the store, and this key does not open them. Run the command with the key of that run. |
| `not_owner`, `network_filesystem`, `in_use`, `session_moved`, `schema_not_current`, `import_pending`, `latched`, `chain_broken` | As for [`store enable-tenancy`](#store-enable-tenancy). |
| `prune_unfinished` | A prune of the audit log began and did not finish. Start the server once, which finishes it, and stop it. |
| `tenancy` | The store was enabled for tenancy, or holds rows of a tenant. |
| `console_accounts` | The store holds accounts or groups of console operators, which cannot be sealed yet. |
| `pending_records` | Postgres: a record that waits for the audit log is damaged or is in the log already. |
| `run_limit_keys` | One of the store's three keys of the run limits is missing or is not as attenuo writes it: the store was changed outside attenuo. |

**What it writes**, in this order:

1. On Postgres, the records that wait for the audit log are moved into it first. Then, in one transaction, the record `encryption.enable` and the store's `min_reader_version`, raised to 3: an older build refuses the store from then on.
2. The first index key and a data key, wrapped by your key, each with its record in the audit log (`encryption.index_key_created`, `encryption.dek_created`). The data key is retired at the end: a server makes its own.
3. The three keys of the run limits (`value_key`, `span_key` and `user_key` in `budget_meta`), sealed under that data key. They do not change, so every counter and window goes on from where it was.

A run that stops in between leaves a store on which no server starts. On Postgres a run that was killed keeps the store for up to 15 seconds: until then the next run is refused as `in_use`. Run the command again with the same key: it goes on from what the store holds. A run that stopped before it made its first key left nothing that shows which key it had, so the next run may be given another one. The record `encryption.enable` then has the digest of the first, and the key records, which name the key in clear, say which one wraps. On a store that is encrypted already the command says so, writes no row and exits 0; on SQLite it empties the write-ahead log if an earlier run could not.

A store that holds sealed entries, or whose record of the step was pruned, with the keys of its run limits in the clear is an error (exit 1): it was changed outside attenuo. No server starts on it either. It never migrates the store.

What was stored before stays readable without the key: the records of the audit log before the step, the values of the other tables, and every backup made before, which also holds the keys of the run limits. On SQLite the free pages of the file can hold rows that were deleted before, until [`audit compact`](#audit-compact---db-path) is run. On Postgres the old versions of the three rows stay in the file of their table, and can stay in the statistics on it, until the statement that the report names has removed them. The file of `pg_statistic` can still hold the old statistics after that ([what to do](../guides/encrypting-stored-data.md#copies-from-before-the-step)). Old rows of the other tables can stay in their files too. All of these are in the write-ahead log and its archive for as long as those are kept.

**The report.** The text says what was checked, what was written and what to do next. With `--json`:

| Field | Meaning |
|---|---|
| `ok` | `true`. |
| `store` | `{"kind": "sqlite", "path": "..."}` or `{"kind": "postgres", "schema": "..."}`. |
| `dry_run` | Whether `--dry-run` was given. |
| `written` | Whether this run turned encryption on, or finished what an earlier one began. |
| `state` | `not_enabled` or `unfinished` (a dry run that passed), or `enabled`, as the store is after the run. |
| `checks_passed` | The codes above whose checks passed. A store that is encrypted already is held to fewer of them. |
| `key` | `backend` and `key_ref` (the path of the key file, or the name of the Vault key), `null` for a store that is encrypted already: its key is not opened then. |
| `next_steps` | What to do next, in order, as sentences for a person. Their wording may change. After the step they name what the store's own files still hold in the clear. On SQLite that is `attenuo audit compact` for the free pages (a dry run names it too), and the `-wal` file when another process that read the database kept it from being emptied: it can hold the old text of the keys of the run limits until it is. On Postgres it is `VACUUM (FULL, VERBOSE, ANALYZE) "<schema>".budget_meta`, run until it kept no old row, for the old versions of its rows and the statistics on them, and the write-ahead log and its archive. |

A refusal is `{"ok": false, "refused": {"code": "...", "detail": "..."}, "checks_refused": [{"code": "...", "detail": "..."}], "checks_passed": [...]}`: `refused` is the first of `checks_refused`, and both lists are empty when it was refused before the checks. A commit that failed, or whose answer was lost, is `{"ok": false, "not_confirmed": "..."}`: start no server, and run the command again. A text that comes from the store or the key service is escaped and cut, and none holds a key.

| Exit | Meaning |
|---|---|
| 0 | Encryption is on, by this run or already, or a dry run passed. |
| 1 | Any other error, as for `store enable-tenancy`, and a config that cannot be read. An error after the first write says "it began and is not finished": run the command again. |
| 2 | A check refused; nothing was written. |
| 4 | A commit was not confirmed. |

### `store rewrap-keys`

Not available yet. In this release the command checks nothing and writes nothing, in every build: it prints the refusal `not_available` and exits 2. With `--json` it prints `{"ok": false, "refused": {"code": "not_available", "detail": "..."}}`. The rest of this section says what it will do: wrap every encryption key of a stopped store again with the newest version of your key, so that the older versions can be turned off ([the steps](../guides/encrypting-stored-data.md#a-new-version-of-the-key)). A running server does the same with [`POST /admin/encryption/rewrap`](http-api.md#wrapping-the-keys-again).

```sh
attenuo store rewrap-keys --config /etc/attenuo/attenuo.toml \
  --db /var/lib/attenuo/audit.sqlite --operator ops --dry-run
attenuo store rewrap-keys --config /etc/attenuo/attenuo.toml \
  --db /var/lib/attenuo/audit.sqlite --operator ops
```

`--config`, `--db`, `--url`, `--schema` and the options of the Postgres connection (`--password-file <PATH>`, `--password-env <NAME>`, `--ca-file <PATH>`, `--client-cert <PATH>`, `--client-key <PATH>`) are those of [`store enable-encryption`](#store-enable-encryption).

| Flag | Meaning |
|---|---|
| `--operator <NAME>` | Required. Who wraps the keys again: 1 to 64 characters of `a-z`, `0-9`, `.`, `_` and `-`. The record `encryption.rewrap` names them, which only a finished run writes. A run that leaves keys is not in the audit log. |
| `--dry-run` | Make every check, say how many keys need an older version, and write nothing to the store. It goes by the version that each row names and opens none: that it is another key than the store's is found by the run itself, before the first row changes. The lock file beside a SQLite database gets this process's id. |

Every server of the store must be stopped, as for `store enable-encryption`, and the same checks are made first: `operator_invalid`, `encryption_section`, `tenancy_config`, `console_scim_config`, `key_beside_store`, `key_service`, `not_owner`, `network_filesystem`, `in_use`, `session_moved`, `schema_not_current`, `import_pending`, `latched`, `chain_broken`, `prune_unfinished`, `tenancy`, `console_accounts`, `pending_records` and `run_limit_keys`. One is new: `encryption_not_on`, for a store that is not encrypted, or on which `store enable-encryption` stopped halfway.

A key is replaced only when what came back from the key service is the same key. A key that does not open stays as it is, is named, and the others are done. When none is left, the three keys of the run limits are sealed under the newest data key and the record is written. A run that was cut off left nothing half done: run it again.

With `--json`: `{ok, store, dry_run, state, kek_version, rewrapped, left, not_rewrapped, next_steps}`. `state` is `finished` or `keys_left`, and `not_rewrapped` lists `{key_id, kek_version, reason, detail}` as [the route](http-api.md#wrapping-the-keys-again) does. A dry run has `state` `nothing_to_do` or `keys_left`, `left`, and `checks_passed`.

| Exit | Meaning |
|---|---|
| 0 | No key needs an older version, by this run or before it, or a dry run passed. |
| 1 | Keys are left, or another error. What was done stays done. |
| 2 | A check refused; nothing was written. |

### `store restore-keys`

Not available yet: `not_available` and exit 2 in every build, as for `store rewrap-keys`. What it will do: put wrapped keys back that were replaced by something that does not open. Postgres only, where each wrapped key that a rewrap replaces is kept ([why](../guides/encrypting-stored-data.md#what-postgres-keeps-of-it)).

```sh
attenuo store restore-keys --config /etc/attenuo/attenuo.toml \
  --url postgres://attenuo_migrate@db.internal/attenuo \
  --password-file /etc/attenuo/pg-migrate.pw --ca-file /etc/attenuo/pg-ca.pem --dry-run
```

`--config`, `--url`, `--schema` and the options of the connection (`--password-file <PATH>`, `--password-env <NAME>`, `--ca-file <PATH>`, `--client-cert <PATH>`, `--client-key <PATH>`) are those of `store enable-encryption`. Log in as the schema's owner, with every server stopped. `--dry-run` says which keys do not open and what can be put back, and writes nothing.

It asks the key service to open every key of the store, and compares each with the commitment in its row, which the server's login cannot change. For one that does not open it looks for a kept row that does. The kept rows are tried the newest and the oldest in turn, so that a good one is found soon, however many rows were put there since. An answer of the key service that is not about the key, such as an outage, ends the command with `key_service` and nothing written. The three keys of the run limits are put back together, as they stood together, when one of them does not open. All of it is one transaction, and what it takes away is kept too, so the command can be undone by hand.

It writes no record to the audit log: a store whose keys do not open cannot seal one. The row that was taken away, with its time, is the trace.

It refuses with `encryption_section`, `tenancy_config`, `console_scim_config`, `key_service`, `encryption_not_on`, `in_use`, `not_owner`, `session_moved` or `schema_not_current`, and with `other_key` when no key opens, neither one in place nor a kept one: then this is not the key of the store, or a version that is needed is turned off.

A key that goes back can need an older version of your key than the newest. The answer then names it: keep that version and those after it enabled, start the server, and [wrap the keys again](../guides/encrypting-stored-data.md#a-new-version-of-the-key), although the audit log has the record of an earlier rewrap.

With `--json`: `{ok, store, dry_run, state, open, put_back, run_limit_keys, lost, not_keys, oldest_version_needed}`. `state` is `all_open`, `can_be_restored` (a dry run), `restored` or `keys_lost`. `put_back` lists `{key_id, kek_version, replaced_at, too_new}`; `too_new` says that the row named a version that the key service does not know, as it can for a moment after a rotation. `run_limit_keys` is `open`, `put_back` or `lost`. `lost` lists the ids for which nothing kept opens. Turn every version of your key on and run it again; those that stay lost need a [backup](../guides/lost-encryption-key.md#put-the-row-back-from-a-backup). `not_keys` lists rows that do not open and that the audit log has no record of: nothing is sealed under them ([what to do](../guides/encrypting-stored-data.md#when-keys-are-left)). After a prune such a row is under `lost`, to be careful: [how to tell the two apart, and why not to delete it](../guides/encrypting-stored-data.md#when-keys-are-left). `oldest_version_needed` is a version, or null when the newest is enough.

| Exit | Meaning |
|---|---|
| 0 | Every key opens, now or as it was; or a dry run found that every one can be put back. |
| 1 | A key is lost, or another error. What could be put back was. |
| 2 | A check refused; nothing was written. |
| 4 | The commit was not confirmed. Run it again: it reads the store. |

### `store purge-replaced-keys`

Not available yet: `not_available` and exit 2 in every build, as for `store rewrap-keys`. What it will do: delete the wrapped keys that were replaced and kept, once they are older than an age. Postgres only.

```sh
attenuo store purge-replaced-keys --url postgres://attenuo_migrate@db.internal/attenuo \
  --password-file /etc/attenuo/pg-migrate.pw --ca-file /etc/attenuo/pg-ca.pem --older-than-days 7
```

| Flag | Meaning |
|---|---|
| `--older-than-days <DAYS>` | Required. Delete what was replaced more than this many days ago; 0 deletes all of it. |
| `--dry-run` | Say how many rows there are, and delete none. |

`--url`, `--schema` and the options of the connection (`--password-file <PATH>`, `--password-env <NAME>`, `--ca-file <PATH>`, `--client-cert <PATH>`, `--client-key <PATH>`) are those of `store migrate`. Log in as the schema's owner. The servers can run. `store restore-keys` can put nothing back that was deleted here, so purge only after the older versions of your key have been off for some days without trouble, and after `store restore-keys --dry-run` has said `all_open` and named no older version. With `--json`: `{ok, store, dry_run, older_than_days, rows}`. Exit 0 when the rows are deleted, 2 on a refusal, 4 when the commit was not confirmed, 1 on any other error.

### `encryption export-keys`

Write a tenant's encryption keys, each wrapped under its key encryption key (KEK), to a new file: the [key bundle](http-api.md#the-key-bundle) an auditor gives to [`audit verify --open`](#opening-the-sealed-entries). Needs the admin token (role `viewer`).

```sh
attenuo encryption export-keys --out keys.json
attenuo encryption export-keys --out acme-keys.json --tenant acme
```

| Option | Meaning |
| --- | --- |
| `--out <PATH>` | Required. The file to write, with mode `0600` on Unix. It must not exist: a bundle belongs to the exports made with it, so an earlier one is never replaced. |
| `--tenant <NAME>` | The keys of this tenant (`GET /t/<tenant>/admin/encryption/keys`, with a token of the tenant's operators), not the default tenant's. |

No key is in the file in the clear, and without the use of the KEK it opens nothing. With the KEK it opens the tenant's whole log and, with a copy of the database, the stored values. It goes on doing so after the platform has shredded the tenant, until the KEK itself is destroyed, so keep it as evidence and as safe as the exports ([what stays with the auditor](../concepts/audit-log.md#opening-a-sealed-log-offline)). The server records each bundle it gives out in the tenant's audit log (tool `admin.encryption.keys.export`), and gives none when it cannot (`admin_action_not_audited`). In a sealed log these records can be read only while the tenant's keys can be used, so list them before a shred ([how](../concepts/audit-log.md#opening-a-sealed-log-offline)). The command reads the answer as strictly as `audit verify --open` does, and writes nothing when it is not a bundle of the tenant asked for. It prints how many keys the file holds; `--json` prints `{path, tenant, exported_at, keys}`.

A tenant without encryption keys has no bundle: the command prints the server's 404 `no_encryption_keys` and exits 1. That is every tenant of a released server, since `[encryption]` is refused at start. There is no form for the platform chain yet.

The server gives a tenant at most 10 bundles a minute, and one at a time ([the numbers](http-api.md#the-key-bundle)). Past that the command prints the server's 429 `rate_limited` or 503 `overloaded`, writes no file and exits 1. It does not try again by itself: run it again after a minute, or a moment after a 503. A place is taken for as long as another bundle is being given out, which can be minutes when its client reads slowly.

### `tenant import`

Copies the history of a single-tenant server into a store with tenancy on, as a new tenant. Multi-tenancy is experimental, off unless you configure it, on main and not in a release yet. The steps around the command are in the guide [Importing a tenant](../guides/importing-a-tenant.md).

```sh
attenuo tenant import --from /backup/single.sqlite --as gamma --jwks single-audit-keys.json \
    --config /etc/attenuo/attenuo.toml --db /var/lib/attenuo/audit.sqlite --operator ops --dry-run
attenuo tenant import --from /backup/single.sqlite --as gamma --jwks single-audit-keys.json \
    --config /etc/attenuo/attenuo.toml --url postgres://attenuo_migrate@db.internal/attenuo --schema attenuo \
    --password-file /etc/attenuo/pg-migrate.pw --ca-file /etc/attenuo/pg-ca.pem --operator ops
```

| Flag | Meaning |
|---|---|
| `--from <PATH>` | Required. The stopped single-tenant server's SQLite file, at this build's schema (start this build's server on it once and stop it). |
| `--as <TENANT>` | Required. The new tenant's name. `default` and `platform` are refused. |
| `--jwks <PATH>` | Required. The public keys that signed the source's checkpoints and anchors (its saved `/.well-known/attenuo-audit-keys.json`, or from a source before that document its `/.well-known/jwks.json`, with retired keys). At most 1 MiB. A private key is refused. |
| `--config <PATH>` | Required. The config file of the target's servers, for the keys they hold ([below](#what---config-is-for)). |
| `--db <PATH>` | The target's SQLite file (`[audit] sqlite_path`). Not with `--url`. Works in every build. |
| `--url <URL>` | The target's Postgres database URL, without a password, as for `store migrate`, with `--schema`, `--password-file` or `--password-env`, `--ca-file`, `--client-cert` and `--client-key` as there. Log in as the schema's owner (`attenuo_migrate`). Needs a build with Postgres support. |
| `--operator <NAME>` | Required. Who imports: 1 to 64 characters of `a-z`, `0-9`, `.`, `_` and `-`. Recorded in the import's marker and in the two records the server writes. |
| `--dry-run` | Make every check and the copy, then roll it back. On SQLite the lock files (`<file>.lock`) get this process's id, and empty `-wal` and `-shm` files can stay. |
| `--delegated-keys-out <PATH>` | A new file for the certificates of the source's [delegated token keys](../decisions/0041-cloud-kms-and-hsm-signers.md), one row as a JSON object in each line. They are not copied, because they are for the source's issuer, and the audit log names them by a digest only: keep the file with the log. A source that holds any is refused without it (`delegated_keys`). A file that is there already is never written over: it is taken when it holds these very rows, as after an import whose commit was not confirmed, and refused otherwise. |
| `--max-rows <N>` | The most rows any copied table of the source may hold. Default 50,000,000. |

Run it with the source's server and every server of the target stopped, on a target with tenancy on that you have just backed up: no command takes an import out again. On Postgres it sees a node that leads, but not a standby: stop those yourself. It moves a single-tenant deployment's history, not its live state:

- **The source is treated as hostile.** It is opened read-only and its triggers and views never run. Before anything is written it checks: types, sizes (16 MiB at most for a value), names matched by their bytes, duplicate record ids, unsigned rows, records from the future, export cursors past the source's head, the ids, subjects, revocation times and revocation reasons of leases, and a chain that does not verify under the keys of `--jwks`. Rows at or below a prune boundary are skipped, not copied. A duplicate key in a copied table, or a value only a Postgres constraint refuses, is caught by the target's insert, which rolls everything back (exit 3). A source with a live lease (at now), an approval that is pending or granted and has not expired, a tenant of its own, a row of customer-held encryption keys or of a user's sign-in at a tool, or a single-writer marker is refused, and so is one with certificates of delegated token keys and no file named for them. Every text of the source is printed escaped and cut.
- **What it copies.** The audit log above the newest prune anchor, its checkpoints and anchors, the history of its leases, approvals and budget counters, its export cursors and its open notices, all under the new tenant's name. Per-user windows, span indexes, replay markers, MCP sessions and the source's key history are not copied. Delegated token keys are not copied either: their rows go to the file of `--delegated-keys-out`, which is written before the copy and removed when the import does not happen.
- **What it never does.** It never writes to a tenant that already exists (a name with any row, a retired name, or another import's marker), never reuses a key the target holds for anything else, and never writes a row of another tenant. An id of a copied table that the target already holds, or a row naming a lease the target holds, is refused (`uuid_collision`).
- **One transaction.** The copy is read back, compared table by table and verified under the source's keys before it commits. The source's public keys are kept with the import in the store, and verify the imported records only: they never verify a token and never sign.
- **The tenant is held** until the platform's config names the import ([`[tenancy.imports.<tenant>]`](config.md#tenancyimportstenant)), the server has a signing key of the tenant's own (not a source key, which is refused as `tenant_key_imported`) and has written the `tenant.import` records, one in the tenant's chain and one in the platform chain. The server writes them before it serves the tenant: at a SQLite start, at a Postgres takeover and at a tenants reload. So after the import, do what `next:` in the report says, in that order. A held tenant has no routes, so its own keys reload answers `404 tenant_unknown`: the tenants reload is the way out of a hold. A Postgres node that does not lead writes nothing and holds the tenant. An import whose records or marker do not agree keeps the tenant held (`tenant_import_mismatch`, `tenant_import_unrecorded`), and no reload lifts that. A tenants reload checks a tenant that is already served too, and holds it when its import no longer agrees or cannot be read; the tenant's own keys reload holds it when its import no longer agrees ([tenancy design](../design/tenancy-enable-and-import.md) section 4.2). Tokens of the source do not verify at the tenant: agents must get new tokens from `/t/<TENANT>/token`.

#### What `--config` is for

A key that signed the source must not be a key the target's servers sign or verify with. The store does not hold those keys, so the command reads them where the servers do: the `[issuer]` key and its retired ones, the platform chain's, and each tenant's, also of a tenant that is disabled or no longer in the tenants directory.

- **Run it as a server runs: on its machine, as its account, from the directory it starts in, with its `ATTENUO__` variables.** A relative path in the config is read from the current directory, and the variables change the config, as they do for the server. The report names the file and each variable that changed it, never a value. On Postgres it sees the key files of this node only.
- **It must be the config of the target's own servers.** The platform key it names must be, or list among its retired ones, the key the target's platform chain was started with; a server does not start otherwise. If it is not, the config is another deployment's, and the answer is `config_mismatch`.
- **It only reads.** It makes no key and writes nothing in those directories. For a key that Vault holds it takes the ids listed in `expected_kids` and does not ask Vault.
- **The answer is whole or a refusal.** A config that is not one of a server with tenancy on, whose store is of the other kind, that names no signing key, or whose tenants directory cannot be read is `config_invalid`. A key file that is missing or cannot be read is `keys_unreadable`: the message says whose key it is. A config whose store has another path or schema than the target given is a `warning:`, and so is a key of the source that a server got after the import was made.

#### Refusals

Each check that fails is a refusal with its code; nothing is written (exit 2).

| Code | Refused when |
|---|---|
| `bad_name` | `--as` is not a tenant name, or is `default` or `platform`. |
| `operator_invalid` | `--operator` is not a name it takes. |
| `jwks_invalid` | `--jwks` cannot be read, is over 1 MiB, or is not a JWK Set of Ed25519 public keys. |
| `keys_missing` | `--jwks` lacks a key that signed a checkpoint or anchor of the source (the key ids are listed), or holds a private key. |
| `config_invalid`, `keys_unreadable` | What `--config` names does not say which keys the target's servers hold ([above](#what---config-is-for)). |
| `config_mismatch` | The config of `--config` is not one of the target's own servers ([above](#what---config-is-for)). |
| `not_a_file`, `not_attenuo`, `schema_version`, `integrity`, `unknown_schema`, `bad_value`, `encryption` | The source is not a file this build can import, as for [`store import`](#store-import). `bad_value` is also an export cursor past the source's head. |
| `opened_copy` | The source is an opened copy of `audit export --open`, which is no store and no evidence. |
| `network_filesystem` | The source, or a SQLite target, is on a network filesystem, where its lock cannot show that no server has it open. Also with `[audit] allow_network_filesystem = true` in the config. |
| `in_use` | A server runs on the source or on a SQLite target. On Postgres, a node holds the leader lease, or another session still holds the lease's row when the wait for it reaches the store's lock timeout, or a node changed the lease during that wait, or another session holds the migration's lock (`store migrate` or another offline store command, or a pooler that kept the lock of an earlier run). |
| `restored` | The source was marked with [`audit restore-mark --end-access`](#audit-restore-mark---db-path) and no server started on it since, or a server ended the access in it and could not record that yet. |
| `latched` | The single-writer latch closed on the source or on a SQLite target ([`audit single-writer`](#audit-single-writer---db-path)). |
| `source_has_tenants` | The source served tenants: it holds a tenancy marker, the marker of an import, a chain other than the default, or a row of a tenant. |
| `delegated_keys` | The source holds a certificate of a delegated token key, of an ended or withdrawn one too, and `--delegated-keys-out` names no file for it, or one that cannot be written or that holds something else. No server of this release writes such a certificate. |
| `live_leases` | The source holds a lease that is neither revoked nor expired now. The detail says how many. |
| `pending_approvals` | The source holds an approval that nobody has decided and that has not expired, or whose end does not read. |
| `granted_approvals` | The source holds an approval that was granted, that no call has used and that has not expired, or whose end does not read. |
| `too_large` | A table of the source holds more rows than `--max-rows`, or so many keys signed the source that the import's marker would be over 64 KiB. |
| `bad_record` | A record of the source is not one a single-tenant store writes: it does not read, names a tenant, has the id of another one, or is of a later format. Also a lease whose times do not read, a lease id in the lease, approval, limit, budget or run label tables that is not 1 to 64 letters, digits, `-` and `_`, or an approval in a state this build does not know. |
| `bad_lease` | The subject of a lease of the source breaks the rules of a `sub`: empty, over 255 bytes, a control character, a character that does not show, or white space at an end. Or the reason of a revocation is blank, longer than 500 characters, or holds a control character or a character that does not show, as for a `reason` at [the HTTP API](http-api.md). The message names the first such lease. The [guide](../guides/importing-a-tenant.md#when-the-command-refuses) says what to do. |
| `future_record` | A record, checkpoint, anchor or revocation of the source is timed more than five minutes after this machine's clock. |
| `source_unverified` | The source's audit log does not verify under the keys of `--jwks`, holds no record, or its newest record is not covered by a checkpoint. Start its server until it signs one, and stop it. |
| `target_not_enabled` | The target is not marked for tenancy ([`store enable-tenancy`](#store-enable-tenancy)), no server has written the platform chain's first record yet (with keys in files, the missing platform key is usually `keys_unreadable` first), or its marker does not agree with its chains. |
| `schema_not_current` | The target is not at this build's schema version, or needs a build that reads a later record format. |
| `not_owner` | Postgres: the login does not have the rights of the role that owns the schema's tables. |
| `session_moved` | Postgres: the command's statements ran on more than one server session, as through a pooler in transaction mode. See [`store enable-tenancy`](#store-enable-tenancy). |
| `tenant_exists` | The target holds a row of the tenant, or another source was imported under this name. |
| `tenant_name_retired` | The name was used by a tenant that was removed. Take another. |
| `key_shared` | A key that signed the source is a key of the target: of its servers, of another tenant's chain, or of another import. |
| `uuid_collision`, `event_id_collision` | An id of a row to copy exists in the target, or a row to copy names a lease the target holds. The detail lists the first ten. |

#### The report

The text says what was copied, what comes next, and ends with the config lines to paste. With `--json`:

| Field | Meaning |
|---|---|
| `ok` | `true`. |
| `tenant`, `source` | The tenant's name and the source's path, as given. |
| `store` | `{"kind": "sqlite", "path": "..."}` or `{"kind": "postgres", "schema": "..."}`. |
| `config` | `path`, `overrides` (the names of the `ATTENUO__` variables that changed it) and `keys` (how many key ids were read). |
| `dry_run` | Whether `--dry-run` was given. |
| `written` | Whether this run made the import. |
| `state` | `imported`, `already_imported` (the same source under the same name: nothing is written) or `not_imported` (a dry run that passed). |
| `source_chain` | The source's audit log: `head_seq`, `head_hash`, `pruned_through` (or `null`), `entries`, `checkpoints`, `anchors`, `kids`, the ids of the keys that signed it, and `key_history_left`, the number of rows of the source's key history (`key_history`), which are not copied. |
| `tables` | For each other table copied, `table`, `rows` and `sha256`, a digest of its rows as stored. |
| `delegated_keys` | The certificates of delegated token keys that were not copied: `rows`, how many the source holds, and `path`, the file they are in (`null` without any, and after a dry run). |
| `marker` | `null` when the import is not in the target, else `sha256`, `operator`, `at`, and the ids of the two records to come, `tenant_record_id` and `platform_record_id`. |
| `warnings` | The warnings of [the section above](#what---config-is-for), as sentences. |
| `tokens_note` | Agents must get new tokens. |
| `next_steps` | What to do next, in order, as sentences for a person. Their wording may change. |
| `config_note`, `config_lines` | A sentence, and the lines that pin this import: `[tenancy.imports.<tenant>]` and `marker = "sha256:..."`. Add them to the platform's config on every node; a server reads them at its start only. A dry run of a new import gives no lines, since the marker is made by the run that writes. To print them again, run the command again with every server stopped. |

A refusal is `{"ok": false, "refused": {"code": "...", "detail": "..."}}`, a failure `{"ok": false, "failed": "..."}`, a commit not confirmed `{"ok": false, "not_confirmed": "..."}`.

| Exit | Meaning |
|---|---|
| 0 | The source was imported, was imported as this tenant already, or passed a dry run. |
| 1 | Any other error: a file cannot be opened, the database does not answer, or `--url` in a build without Postgres support. A usage error too, and a report that could not be printed: the import may be made then, and running the command again says so. |
| 2 | A check refused; nothing was written. |
| 3 | The import failed after it began writing. It was rolled back whole: nothing is kept. |
| 4 | The commit failed or its answer was lost, on either store: the import may or may not be in the target. |

**After exit 4**, start no server yet, and run no other store command. On SQLite, look at what stopped the commit first: a full disk, or a disk with errors. On Postgres, wait until the database answers and no session of the import is left in `pg_stat_activity`: a commit that waits for a synchronous standby may still go through. Then run the same command again. It reads the import's marker: `already_imported` with the config lines when the commit went through, a new import when it did not.

### `policy reload`

Ask the server to re-read its policy file. Needs the admin token.

### `policy show`

The policy set the server has in force (`GET /admin/policies`): the file path, the `sha256` and load time of the text it loaded, the policy ids, any validation warnings, then each policy's text. After an edit that was not reloaded, this is still the old text. Needs the admin token.

### `policy check`

Lint the policy file as it is on the server's disk now, against the running schema and with the id rules the running engine applies (with tenancy on, those of `policy lint --tenancy`), without loading it (`GET /admin/policies/check`). The `users` warning on `User::"<sub>"` applies when the server trusts more than one issuer, as in `policy lint --config`, and is left out for a policy statement that reads the issuer in the same way. Prints the issues as `policy lint` does (`path:line:column: severity[stage] (policy id): message`), the counts, the heaviest policy, whether the file differs from the loaded set, and whether a reload would succeed. Exit 0 when it would, 2 when the file has errors. Needs the admin token.

### `policy evaluate`

Dry run: what the loaded policies decide for one call (`POST /admin/policies/evaluate`). The capability stage and Cedar run as for a real call; the lease check does not, and nothing is audited or counted. Prints the decision and reason, the policies that decided, where the chain came from and any diagnostics. Exit 0 for allow, 2 for deny. Needs the admin token.

| Option | Meaning |
| --- | --- |
| `--token <JWT\|->` (`ATTENUO_TOKEN`) / `--token-file PATH` | The delegation token whose chain makes the call. An expired token is accepted and reported as expired. |
| `--chain-file PATH` | A delegation chain as JSON instead of a token. The server checks only its shape, so the answer says `admin supplied`. Not with `--token` or `--token-file`. |
| `--upstream` | MCP upstream name. Required. (`--server` after `policy evaluate` is a deprecated spelling.) |
| `--tool` | Tool name. Required. |
| `--arg` | Tool argument. Repeatable. |

```sh
ATTENUO_TOKEN="$CODER" attenuo policy evaluate --upstream github --tool create_issue --arg repo=acme/api
```

### `policy test <FILE>...`

Run YAML policy test files, offline by default (`--via` sends the cases to a running server instead). Exit 0 if every case passes, 2 if any fails, 1 if a file cannot be run. The format is in [Writing policies](../guides/writing-policies.md).

After the cases, the run lists the policies no case exercised: `N of M policies not exercised:` and one `file:line  id` line each, or `all M policies exercised`. A policy is exercised when it is among the policies that decided at least one evaluated case (the `policy_ids` of the result), whether that case passed or not. Test files that name the same policy file share its policies. With `--json` the output has a `coverage` object: `policies` (the total), `exercised`, and `unexercised` as `[{id, file, line}]`.

| Option | Meaning |
| --- | --- |
| `--fail-on-unexercised` | Exit 2 when some policy was not exercised, even if every case passed. Off by default. |
| `--via local\|authzen\|admin-evaluate` | Where the cases are decided. `local` (default) builds the engine from the test file and runs offline. `authzen` sends each case to `POST /access/v1/evaluation` of the server named by the global `--server`, with the token below as the bearer. `admin-evaluate` sends each case, with its own chain, to that server's admin dry run `POST /admin/policies/evaluate`, with the admin token (`ATTENUO_ADMIN_TOKEN`, `--admin-token-file`, `--admin-token-stdin` or `--admin-token`, before or after `policy test`). |
| `--token <JWT\|->` (`ATTENUO_TOKEN`) / `--token-file PATH` / `--dpop-key PATH` | With `--via authzen`: the delegation token whose chain makes every call, and its DPoP key if it is bound to one. Refused with the other arms. |
| `--schema-file PATH` | Cedar schema file replacing the built-in base schema (the entity types) for every test file, over the `[policy] schema_path` of a server config named by `catalog:`. It must still declare `User`, `Agent in [User, Agent]`, `Server` and `Tool in [Server]` with every attribute of the default, required and of the same type; otherwise the file cannot be run (exit 1) and the error says what is missing. Only with `--via local`: refused with the other arms, since the server validates with its own schema. |
| `--watch` | Run again whenever a test file, or the policy file, catalog or server config, or base schema file one of them reads, changes. The files are polled every 250 ms (no file-notification dependency); a change runs the suite once it has stayed unchanged for 200 ms. The screen is cleared before each run (not with `--json`), and a `watching N file(s)` line goes to stderr. Exit with Ctrl-C. Works with every `--via`. |

With `--via authzen` the server decides with its own policies, catalog and clock, and takes the chain from the token, so the test file's `catalog`, `unknown_tools` and `now` do not apply (a `note:` says so for `now`), and the unexercised list is computed against the test file's local `policies` file. A case that sets something the endpoint cannot carry is skipped, not failed, and the run prints why: `session`, `approval`, `budget`, `usage` or `user.authenticated_at_unix`; a `user` other than the default that differs from the token's user (subject, issuer, attributes); a `chain` whose agents differ from the token's, or whose explicit `capabilities` differ from the token hop's. The summary then reads `N passed, M failed, K skipped`, and `--json` has `skipped` per file and in total. A refused token or an unreachable server stops that file with an error (exit 1). Each evaluation is a real decision, so the server writes an audit record for every case it decides.

```sh
attenuo --server https://attenuo.internal policy test --via authzen --token-file coder.jwt policy_test.yaml
```

With `--via admin-evaluate` the server also decides with its own policies, catalog and clock, but each case's own chain is sent (`subject.properties.chain`, checked by the server for shape and against its `max_depth`, not for having been issued by it), with the case's `session`, `approval`, `usage` and `budget` as the run's state. The route checks no lease, charges nothing and writes no audit record. So every case replays as written and none is skipped. A case's `budget` goes as the dry run's `budget` block, with only the members the case sets: limits in the case's chain that match the call are checked against it by the server's own limit check (`budget_exhausted` when spent, unlike offline, where `budget` only sets `context.budget`), and with no such limit Cedar sees the figures as given, as offline. The chain is stamped at the current time, because the server validates it at its own clock; an explicit `user.authenticated_at_unix` moves with it, keeping its distance from the file's `now`, and a `note:` says that `now` is not sent. A case without `session` or `usage` is sent as an untainted run with no usage, so nothing is read from the server's store. A case the server refuses with 400 (a chain deeper than its `max_depth`, an approval `by` other than `user`, `operator` or `policy`, a negative `budget` figure) is that case's error, reported as failed; any other refusal (a wrong admin token, a server without the route) or an unreachable server stops that file (exit 1). The unexercised list is computed against the test file's local `policies` file, as with `authzen`.

```sh
# --admin-server: the admin API's address, for a server that sets [admin] listen
attenuo --admin-server http://127.0.0.1:9102 --admin-token-file /run/secrets/attenuo-admin \
  policy test --via admin-evaluate config/policies/default_test.yaml
```

### `policy lint <POLICY>`

Parse a Cedar policy file and validate it against the generated schema. Prints errors with line and column. Exit 0 if clean, 2 if there are errors. Exit 1, with a message on stderr, when there is no schema to check against: a file cannot be read, or the schema with the tools of the catalog is over [its size limit](../guides/writing-policies.md#how-large-a-schema-may-be). A last line names the heaviest policy, the one whose cost grows fastest with the size of an argument, in units for each byte ([what a call may cost](../guides/writing-policies.md#what-a-call-may-cost)); `--json` has it as `heaviest_policy` (`{policy_id, units_per_byte}`, or `null` when no policy costs more on a larger argument).

With `--config`, it also reads the config's `[[root_grants]]` capabilities and prints `<config>: warning: [[root_grants]] ...` for each `prefix` constraint on an argument that looks like a file path, recommending `path_prefix` ([why](../concepts/capabilities-and-attenuation.md#prefixes-of-strings-and-of-paths)). These warnings do not change the exit code; `--json` lists them under `capability_warnings`. When the config's `[[idps]]` and `[[wag_issuers]]` entries name more than one distinct `issuer`, every `User::"<sub>"` in the policy is a warning (stage `users`): the `User` id is the `sub` alone, so it names the user with that `sub` at each issuer ([why](../guides/writing-policies.md#users-with-the-same-sub-at-two-issuers)). A policy statement that reads `context.originating_user.issuer` (or a `User` entity's `issuer`) is not warned. This only checks that the statement reads the issuer, not that it restricts it, and it is per statement: another policy in the file without the check is still warned. An id with a quote, a backslash or a character that does not print is shown escaped, as it is written in Cedar; so is the id in the bare action error. It does not change the exit code either, and `--json` lists it in `issues`. Without `--config` this check is off. It does not run the server's start-up checks on `[[root_grants]]` (the reserved agent id, a capability that does not parse, a server or tool name that is not allowed, the size bounds, limits no token may carry): a configuration that passes `policy lint` can still refuse to start, and the server's message names the entry.

| Option | Meaning |
| --- | --- |
| `--config` | Server config whose `[policy.catalog]` declares the tools, or a JSON catalog. Without it, the tools are declared from the policy's own `<server>/<tool>` action names and a `note:` lists what could not be checked (tool attributes, input types, user attributes). |
| `--schema-file PATH` | Cedar schema file replacing the built-in base schema, over the config's `[policy] schema_path`. Checked as the server checks it at start: a file without the required entity types, attributes or hierarchy is an error (exit 1). |
| `--tenancy` | Lint the file as a tenant's policy file with tenancy on: a policy id a reload there refuses is an error (stage `ids`, exit 2). That is an id that starts with `platform:` in any case (the [platform guard](../guides/writing-policies.md#the-platform-guard-tenancy)'s), or one that is not printable ASCII or has a space at either end. |
| `--schema` | Also print the generated schema. |

### `approval list` / `show` / `grant` / `decline` / `verify`

Approvals of gated calls, as the operator (admin token, `ATTENUO_ADMIN_TOKEN`).

| Command | Does |
| --- | --- |
| `approval list [--chain-id ID] [--state pending\|granted\|declined\|consumed] [--limit N] [--cursor CURSOR \| --all]` | `GET /admin/approvals`: one line per approval, newest first (id, state, call, run, expiry, holder: `none`, `dpop` or `certificate`), followed by a `!` line when another live approval for the same hop and call was asked for by a different holder (`same_call_waiting`). One page (`--limit` 1 to 500, server default 100); when more exist the last line is `more: approval list ... --cursor <next_cursor>, or --all`, the command for the next page with the filters and `--limit` you gave. `--all` follows the cursor and lists every match (`--json` then prints `{approvals, next_cursor: null}` with all of them). |
| `approval show <ID>` | `GET /admin/approvals/{id}`: the exact call with its arguments, the call hash, user, agents, run and lease, the labels the run carried with their audit seqs, the arguments that count as untrusted, whether the server checked all that the run has read, the times, and who decided; `holder`, the DPoP key or TLS client certificate a request must prove to consume it (`binding`, ADR-0027), and a warning when another live approval for the same call was asked for by a different holder: check `holder` before granting. |
| `approval grant <ID>` | `POST /admin/approvals/{id}` with `grant`. The agent's identical retry then runs once. Recorded as `by = "operator"`. |
| `approval decline <ID>` | The same with `decline`. |
| `approval verify <TOKEN> [--jwks URL\|PATH] [--issuer S] [--audience S] [--chain-id ID] [--lease ID] [--call-hash HEX] [--jkt JKT\|none \| --x5t-s256 X5T\|none]` | Offline: verifies a signed approval token (`typ: attenuo-approval+jwt`) against the issuer's JWKS (an `http(s)` URL, a file, or `<server>/.well-known/jwks.json` by default): signature (`EdDSA` or `ES256`, by [the kind of the key](http-api.md#keys-and-algorithms-of-tokens)), `typ`, `iss` and `aud` (default: the token's own), `exp`, and each binding given (`--jkt none` for a bearer hop; `--x5t-s256 X5T` for a hop bound to a TLS client certificate). Prints the claims and `VALID` or `INVALID: <reason>`, exit 0 or 2; `--json` prints `{header, claims, valid, error}`. `-` reads the token from stdin; a token on the command line prints a warning. It proves the grant was made, not that it is unused. |

The grant's answer (and `approval show` while the approval is granted) carries `approval_token`, which an agent may send with its retry instead of relying on the identical-call lookup ([HTTP API](http-api.md#approval-tokens)).

A grant or decline of an approval that is no longer pending fails with `approval_not_pending`, `approval_expired` or `lease_revoked`, and one of an approval the server holds after a change to it was not recorded fails with `approval_unrecorded`. `--json` prints the server's answer. A user approves with their own ID token at `POST /approvals/{id}`; the CLI does not do that for them.

### `authzen eval`

Ask the decision endpoint whether the token's chain may make a call, without making it.

| Option | Default | Meaning |
| --- | --- | --- |
| `--token <JWT\|->` (`ATTENUO_TOKEN`) | | Delegation token, sent as the bearer; `-` reads it from stdin. Or `--token-file PATH`. |
| `--dpop-key PATH` (`ATTENUO_DPOP_KEY`) | | The DPoP key a bound token needs. |
| `--upstream` | `github` | MCP upstream name. (`--server` after `authzen eval` is a deprecated spelling.) |
| `--tool` | | Tool name. Required. |
| `--arg` | | Tool argument. Repeatable. |

### `authzen search`

List the tools of one MCP upstream that the token's chain may call with these arguments, without calling them: AuthZEN action search, `POST /access/v1/search/action` ([AuthZEN conformance](authzen.md#action-search)). The candidates are the tools the server's `[policy] catalog` lists for the upstream that the token's capabilities name. A search writes one `search` audit record, charges no run limit and takes no approval, so an approval-gated tool is never listed.

| Option | Default | Meaning |
| --- | --- | --- |
| `--token <JWT\|->` (`ATTENUO_TOKEN`) | | Delegation token, sent as the bearer; `-` reads it from stdin. Or `--token-file PATH`. |
| `--dpop-key PATH` (`ATTENUO_DPOP_KEY`) | | The DPoP key a bound token needs. |
| `--upstream` | `github` | MCP upstream name. |
| `--arg` | | Argument every candidate is decided with, as `context.input`. Repeatable. |
| `--limit N` | the server's `[authzen] max_batch` | How many catalogued tools one page evaluates (at least 1; a larger value is clamped by the server). A page can list fewer tools, even none, while more pages remain. |
| `--page-token TOKEN` | | Ask for the page after the one that printed this token, with the same delegation token, server and arguments (`--limit` may change); otherwise 400 `invalid_cursor`. |
| `--all` | | Follow the pages to the last one and print every result. Not with `--page-token`. |

It prints one `<upstream>/<tool>` per line, then `next page: --page-token <token>` while more pages remain; `--json` prints `{"page": {"next_token", "count"}, "results"}` in the server's shape, with every page's results under `--all`. The exit status is 0 whether or not a tool is listed; a refused request (a bad token, `--upstream` naming one tool, a token the server did not issue) is 1.

```sh
attenuo authzen search --upstream github --arg repo=alice/public-docs --all
```

### `stdio-bridge --listen ADDR -- <COMMAND>...`

Run a local STDIO MCP server as a child process and serve it as a Streamable HTTP MCP endpoint at `http://ADDR/mcp`, so that it can be an [`[[upstreams]]`](config.md#upstreams) entry of the proxy. The guide is [STDIO MCP servers](../guides/stdio-servers.md). Everything after `--` is the command and its arguments. The child inherits the bridge's environment, minus every variable whose name starts with `ATTENUO_` (the CLI's and the server's secrets, and the `ATTENUO__*` configuration overrides). Its stderr goes to the bridge's stderr. Once bound, the bridge prints `listening on http://ADDR/mcp` on stdout.

| Option | Default | Meaning |
| --- | --- | --- |
| `--listen ADDR` | | IP address and port to serve on, for example `127.0.0.1:3001`. Port 0 picks a free one. Required. |
| `--allow-non-loopback` | off | Accept a `--listen` address that is not loopback. Without it such an address is refused (exit 1). The bridge does not authenticate its callers: anyone who can reach it calls the STDIO server without attenuo. |
| `--timeout SECS` | `90` | How long a request waits for the child's answer (1 to 3600). Past it the caller gets HTTP 504 and a JSON-RPC error `-32603` with its own id. A late answer is dropped. Keep it below the proxy's `upstream_response_timeout_seconds` (120 by default), so the bridge answers before the proxy gives up. |
| `--max-request-bytes BYTES` | `4194304` (4 MiB) | Largest HTTP request body. A larger one is HTTP 413 and is not sent to the child. |
| `--max-line-bytes BYTES` | `16777216` (16 MiB) | Longest line read from the child's stdout. A longer line is dropped with one line on stderr, and the request it answered times out. |
| `--verbose` | off | One line on stderr for each message of the child the bridge drops or answers itself. |

What the bridge does with each message:

- A `POST` with a request is written to the child as one line, with its `id` replaced by a number unique to the bridge, and answered with the child's response (`200`, `application/json`) with the caller's `id` put back. Two callers that use the same id each get their own answer.
- A `POST` with a notification is written to the child and answered `202` with no body. A `POST` with a response is answered `202` and dropped, because the bridge never passes the child's own requests on.
- A batch (a JSON array) is refused with `400` and JSON-RPC `-32600`. So is a request whose `id` is not a string or a number. A body that is not JSON is `400` and `-32700`. A `Content-Type` other than `application/json` is `415`. A request with an `Origin` header is `403`: the proxy never sends one, and a browser always does.
- `GET` and `DELETE` on the endpoint are `405`. There is no server-to-client stream and no `Mcp-Session-Id`: the child is one MCP session.
- `initialize` is sent to the child once. A later `initialize` gets the child's first answer, with its own id, and is not sent on. Only the first `notifications/initialized` reaches the child.
- The child's notifications (progress, log messages) are dropped. Its requests (sampling, elicitation, roots, ping) are answered at once with JSON-RPC `-32601`. A line that is not a JSON-RPC message is dropped. On exit the bridge prints how many of each it dropped.

The child's arguments and environment are never printed; error messages name only the program. Exit status: 0 after SIGINT, SIGTERM, SIGHUP or SIGQUIT; 1 when the child cannot be started, or exits or closes its stdout (the bridge does not restart it), or `--listen` is refused or in use. On the way out the bridge closes the child's stdin, waits up to 2 seconds for it to exit, then kills it. Then the processes the child started are stopped too: the child runs in a process group of its own, and what is left of the group gets SIGTERM, up to 2 seconds, then SIGKILL (SR-135). A process that left the group is not reached. Stopping can so take up to about 4 seconds. The child is not in the terminal's foreground group, so it cannot read from the terminal. On Windows only the child is killed.

```sh
attenuo stdio-bridge --listen 127.0.0.1:3001 -- npx -y @modelcontextprotocol/server-filesystem /srv/docs
```

### `connect --upstream NAME`

A STDIO front for desktop MCP clients (Claude Desktop, Claude Code, Cursor), which start a local MCP server as a command and talk to it over STDIO. The client starts `attenuo connect` in place of the MCP server. It reads MCP messages from stdin, one JSON-RPC message per line, sends each one to the proxy at `<--server>/mcp/<NAME>` as a Streamable HTTP `POST` with a fresh delegation token as the bearer, and writes what comes back to stdout, one message per line. It decides nothing and adds no authority: it sends the token it was given, and only to `--server`. The guide, with the configuration for each client, is [Desktop clients](../guides/integrating-mcp-clients.md#desktop-clients-claude-desktop-claude-code-cursor).

```sh
attenuo --server http://127.0.0.1:8080 connect --upstream github --token-command '/usr/local/bin/get-attenuo-token alice'
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--upstream NAME` | | The upstream name, as mounted at `/mcp/NAME`. Required. |
| `--token-command CMD` | | A program and its arguments, as one string, that prints a delegation token on the first line of its stdout. See below. |
| `--token-file PATH` | | Read the token from the first line of this file, and read it again whenever a new token is needed. Something else keeps the file fresh. |
| `--token-command-timeout SECS` | `60` | How long the token command may run (1 to 600). Past it, it is killed and counts as failed. Only with `--token-command`. |
| `--timeout SECS` | `300` | How long one request may take, its answer included, also a streamed one (1 to 86400). Past it the client gets a JSON-RPC error with the request's id. |
| `--max-message-bytes BYTES` | `16777216` (16 MiB) | Largest single message: a line from stdin, a JSON answer, or one event of a streamed answer. |
| `--max-stream-bytes BYTES` | `67108864` (64 MiB) | Most bytes read from the streamed (SSE) answer to one request, all its events together. |
| `--max-in-flight N` | `64` | Most requests waiting for an answer at once (1 to 4096). A request over the limit gets a JSON-RPC error at once and is not sent. |
| `--resource URL\|auto` | none | Ask for tokens bound to this endpoint (RFC 8707). Repeatable. See **Binding the token to the endpoint** below. |
| `--allow-unbound-token` | off | With `--resource`: use a token bound to no endpoint, or one that is not an attenuo token, with a warning, instead of refusing it. For a token command that gets its tokens another way. |

**The token.** It comes from exactly one place: `--token-command`, `--token-file`, or, with neither, the `ATTENUO_TOKEN` environment variable. `--token-command` and `--token-file` cannot be given together.

- `--token-command` is split into words the way a shell splits a command line: spaces separate words, `'...'` keeps its text as it is, `"..."` keeps its text except that `\"`, `\\`, `\$` and a backslash before a backtick stand for the character, and a backslash outside quotes keeps the next character. No shell runs it, so there are no variables, globs, pipes or redirections. For those, give a script, or `sh -c '...'`. A first word of the form `NAME=value` (a shell habit) is refused, since no shell would read it: use `env NAME=value CMD ...`, a wrapper script, or the client's `env` setting. On Windows, the backslash is an escape here too, so write paths with forward slashes (`C:/Tools/get-token.exe`) or put them in single quotes. The command runs at start and again whenever a new token is needed. It gets this process's environment, an empty stdin (stdin carries MCP), and its stderr goes to this process's stderr. Exit status other than 0, a timeout, or an empty first line is a failure. On Unix it runs in a process group of its own, and on a timeout the whole group is killed, so a process it started does not stay behind.
- `ATTENUO_TOKEN` is used as it is and never replaced. When it expires, the connector says so once on stderr and answers every request with a JSON-RPC error without sending it.
- A token that has already expired at start, or expires within 5 seconds, is refused (exit 1), from every source.
- A token must be visible ASCII and at most 16 KiB. A token bound to a DPoP key (`cnf.jkt`) gets a warning: the connector sends no DPoP proofs, so the proxy refuses it.

**Binding the token to the endpoint.** `attenuo connect` gets no token itself, so it cannot send `resource` to `POST /token` itself. With `--resource`, it does three things:

- `--resource auto` is replaced at start by the endpoint's own URL: the connector fetches `<--server>/.well-known/oauth-protected-resource/mcp/<NAME>` (with `Accept-Encoding: identity`, no redirect followed, at most 64 KiB, 10 seconds), and uses its `resource` only when it is `<--server>/mcp/<NAME>` byte for byte, as RFC 9728 §3.3 asks. A `404` (discovery is off), a redirect, any status but `200`, a compressed body, a body that is not JSON, is too large or has an object with a member twice, or a `resource` that names anything else stops it with exit 1 before any token is fetched. When `--server` is not the server's `public_url` (a loopback address in front of a public name), `auto` refuses; pass the URL from the metadata as `--resource URL` after checking it. A `--resource URL` is used as it is. At least one value must end in `/mcp/<NAME>`, or the connector refuses to start: the proxy would refuse every token.
- The values go to `--token-command` in `ATTENUO_RESOURCE`, separated by spaces. `attenuo token exchange` reads that variable when it has no `--resource` of its own, so a token command that runs it gets bound tokens without a change. A command that mints tokens another way can read the variable. A token file and `ATTENUO_TOKEN` cannot be asked for anything, and stderr says so.
- Each new token is read (without checking its signature). One bound to endpoints that do not include every value is refused like a bad fetch: at start the connector exits 1, later it keeps the old token and tries again after the usual pause. One bound to no endpoint, or that is not an attenuo token (its resources cannot be read), is refused the same way: `--resource` asked for a bound token, and the stderr of a stdio bridge is rarely read. `--allow-unbound-token` uses such a token instead, with a warning on stderr, for a token command that gets its tokens another way; a server under `"optional"` accepts it anywhere.

A `401` with `resource_mismatch` (the token is bound to other endpoints) or `resource_required` (the server takes only bound tokens, `[token] resource_indicators = "required"`) gets a line on stderr with the reason and what to change, besides the usual one new token and one more try.

Why `--resource` is off by default, and `auto` must be asked for: the connector cannot know whether the server binds tokens. RFC 8707 defines no metadata member that says so, and a server with `[token] resource_indicators = "off"` serves the same metadata as one with `"optional"`, then refuses every `resource` with `resource_unavailable`. A default `auto` would break every token command on such a server, and on a server without discovery it could only be skipped quietly, which would make a missing binding look like a working one. An unbound token keeps working wherever it did, so asking is the safe default; a server that wants every token bound says so with `"required"`, and the connector then says what to do.

**Keeping the token fresh.** The connector reads the token's `exp` without checking the signature. It gets a new token when two thirds of the token's lifetime have passed (and never sooner than a second after the last one), and at once when the proxy answers 401. The request that got the 401 is then sent once more with the new token, and only once; a second 401 is passed to the client. A token whose `exp` cannot be read (not an attenuo token) is replaced only on a 401. Only one fetch runs at a time. A fetch fails when the command or the file fails, and also when it gives the same token again, or a token that has expired or expires within 5 seconds. After a failure the next fetch waits 1, 2, 4, ... seconds, at most 30, and the count starts again only after a fetch that works. Requests that need a new token while a fetch runs wait for it and use its token. When it failed, or the pause after the last failure has not passed, they get that failure without a new fetch, so an interactive helper is not started once per request.

**Renewing the lease.** In the background, `POST /token/renew` with the current token: once when a token is new, then at a third of the `expires_in` the answer gives, at most once a second. The server's renewal repairs the token's own lease when it has lapsed, so `lease_expired` comes only from an ancestor's lease, `lease_unknown` from a lease the server does not know, and `chain_not_issued` from leases that were issued for another chain. Any of them, or a 401, gets a new token (with a new lease) from `--token-command` or `--token-file`, after 1, 2, 4, ... seconds. With `ATTENUO_TOKEN`, renewal stops instead. Any other failure is tried again after 1, 2, 4, ... seconds, at most 30. A new token does not reset that pause; a renewal that works does.

**A revoked lease.** `lease_revoked` is final when attenuo says it: in the answer to a renewal, in a 401 (an upstream's 401 reaches the connector as a 502), in the proxy's stream-end event on an SSE answer or the listen stream (`"id": null`, `-32001`; the proxy rewrites an upstream's event of that shape to `-32005`; the connector judges the event as it came, and the client gets it as the request's answer, with the request's id; an answer is read as SSE only when its media type is exactly `text/event-stream`, as the proxy reads it, so a body the proxy relayed unscreened never counts), or in a `-32003` denial whose `error.data.decision_id` the answer's `X-Attenuo-Decision-Id` header names. The proxy passes an upstream's own JSON-RPC errors on unchanged but for a few ([errors](http-api.md#errors)), so `error.data.reason` alone proves nothing: an upstream's error that says `lease_revoked` is passed on to the client like any other answer, and the connector goes on. The SDKs read the proxy's answers by the same rules. In one rare case the proxy cannot name the cause: a call stopped by the lease check just before the forward, when no audit record could be written for the stop, is answered 401 `lease_error`. That is not final; the connector ends at its next request, which the proxy refuses 401 `lease_revoked`, not at once. The connector fetches no new token from then on, not even on a 401, and sends nothing more. The request that saw it gets the proxy's answer. Every other request in flight gets a JSON-RPC error `-32603` with `error.data.reason` `lease_revoked`. stderr says so in one line, and the connector exits with status 3, so that the client shows the server as stopped instead of one that fails every call. Restart it with a new token to start again.

What happens to each line from stdin:

- A request is sent with `Accept: application/json, text/event-stream`, `Content-Type: application/json`, the bearer, and, after `initialize`, the `Mcp-Session-Id` the proxy returned and the negotiated `Mcp-Protocol-Version`. Requests may be in flight together. `initialize` and notifications are sent in the order they are read, and the next line is read when they are done.
- A JSON answer is written as one line. An SSE answer is written one message per line, in order, the upstream's notifications and requests in it too, up to the answer to the request. `202` with no body writes nothing for a notification.
- A notification or a response from the client is never answered on stdout. When the proxy refuses one (a bad token, a lost session, a `4xx` with a JSON-RPC error), stderr says so and nothing is written. Requests and notifications from the server in the same answer are still written.
- `notifications/cancelled` stops the local work for the request it names and frees its place under `--max-in-flight`. That request gets no answer. The notification is sent to the proxy too.
- A request whose id is the id of a request still in flight gets `-32600`.
- The proxy's own JSON-RPC errors (a denial, `-32003`, or `-32001` on a bad token) are passed on as they came. An error with a null or missing id, a refusal of the proxy's before it read the request or an error of the upstream's that the proxy recorded, gets the request's id, so that the client can match it.
- A request that cannot be answered gets a JSON-RPC error `-32603` with its id, a message that starts with `attenuo connect:`, and `error.data.reason`: `unreachable`, `timeout` or `transport` (the network), `http_status` (an HTTP error without a JSON-RPC body), `redirect`, `not_jsonrpc`, `no_answer` (`202` for a request), `too_large`, `no_token`, `too_many_in_flight`, or `session_ended`. A notification or response that cannot be delivered is only logged.
- A line that is not JSON gets `-32700` with `"id": null`. A JSON array (a batch) gets `-32600` with `"id": null`: MCP 2025-06-18 removed batching. A line over `--max-message-bytes` gets `-32600` with `"id": null`. An empty line is skipped.
- A `404` to a request that carried the session id means the proxy no longer knows the session (it ended, or the proxy restarted). A desktop client does not send `initialize` again to a process that is still running, so the connector does it: it keeps the client's `initialize` and `notifications/initialized`, sends them again once to open a new session (the answer is not written to stdout), sends the request once more, and opens the listen stream again on the new session. stderr says so in one line. When the new session cannot be opened, that request gets `-32603` with `session_ended`, and the next request tries again; there is no loop. A session the proxy gave that will not be used (the answer to `initialize` was not a result, or `notifications/initialized` failed) is ended with `DELETE`, which releases it at the proxy whatever the MCP server answers. When the request gets a `404` on the new session too, the client gets the proxy's error. An upstream that loses every session at once (hostile, or broken) cannot make each request open a new one: after a try that gave no session a request could use (no request got a `2xx` on it since), the next try waits 1, 2, 4, ... seconds, at most 30 (timed on the monotonic clock), and a request in that pause gets `session_ended` at once. A `2xx` to a request sent on a session ends the pause; one to a notification does not.
- No redirect is followed. A `3xx` answer is a JSON-RPC error, and nothing is sent to its `Location`.
- `--tls-ca-cert`, `--tls-client-cert` and `--tls-client-key` ([global options](#global-options)) apply to every request it sends to `--server`. A desktop client that starts it passes them in its arguments or its `env` setting.

**The listen stream.** After `notifications/initialized` is accepted, the connector opens `GET` on the endpoint for messages from the server. Its headers must come within 30 seconds; the stream itself may then stay quiet for as long as it likes. A `405` (the upstream has none) ends it quietly. A `404` ends it until the next request opens a new session. The requests and notifications it carries are written to stdout; responses on it (the proxy's end-of-stream error) are not, since they answer nothing the client sent. When it ends it is opened again after 1, 2, 4, ... seconds (at most 30), with `Last-Event-ID` when the stream gave event ids.

**The end.** At end of stdin, or on SIGINT, SIGTERM, SIGHUP or SIGQUIT, the connector stops reading, gives the requests in flight 5 seconds to finish, sends `DELETE` with the session id, and exits 0. A signal is seen even while a line is being handled (an `initialize` that waits, a write to stdout that waits). When the last lines cannot be written within a second, because the client does not read stdout, the connector exits without them. Exit status 3 after `lease_revoked` (see above). Exit status 1 when no token can be had at start (the token command fails, the file is missing or empty, `ATTENUO_TOKEN` is unset, the token has expired), or `--server`, `--upstream` or `--token-command` is not valid. That happens before stdin is read and nothing is written to stdout. `--server` must be an `http://` or `https://` URL without a user name, password, query or fragment. With `http://` to a host that is not loopback, stderr gets a warning at start: the token then travels in cleartext for as long as the connector runs. `--admin-token-stdin` cannot be used with `connect`, since stdin carries MCP.

**What is logged.** stdout carries MCP messages only. On stderr: where it forwards to, each new token's source and how long it lives, failures of renewals and of token fetches, requests that got no answer (by method), notifications and responses that could not be delivered, a lost session and the new one, a revoked lease, and how many requests were dropped at the end. The token, the token command's arguments and the content of messages are never logged; the token command is named by its program only. Strings from the server's error bodies are logged with control characters escaped.

Tested in `crates/attenuo-cli/tests/connect.rs`, which runs the binary in front of a real attenuo server (configured by `attenuo init`) and a fake MCP server, in front of a canned HTTP server for answers the proxy rarely gives, and in front of a fake upstream that forgets its sessions. The tests cover the handshake, allowed and denied calls, concurrent requests, JSON and SSE answers, the listen stream's first opening and a `405`, a refused token replaced from `--token-command` and from `--token-file`, a token command that fails at start, one that times out (its child is gone too) and one that starts with `NAME=value`, an expired token at start from each source, a command that keeps giving expired tokens (tried after 1, 2, 4 s, not in a loop), an unchanged token file with a `lease_unknown` renewal (no loop), five refused requests sharing one failing fetch, renewal (counted in the audit log), a revoked lease seen by the renewal, by a request, with another request in flight and during a streamed `tools/call` answer (exit 3, no new token), a lost session opened again (and the listen stream with it), a new session that cannot be opened, a cancelled request, notifications and responses that the proxy refuses (nothing on stdout), the `http_status`, `redirect`, `no_answer`, `too_large` and `too_many_in_flight` errors, the cleartext warning, and the end at end of stdin, on SIGTERM, and on SIGTERM while stdout is not read. Not run by the tests: SIGINT, the `unreachable`, `timeout`, `transport` and `not_jsonrpc` errors, and Windows. `lease_revoked` on the listen stream is tested with the fake upstream that forgets its sessions, not with a real server. The token schedule, the checks on a fetched token, the sorting of renewal answers and the arithmetic on an unverified `exp` are unit tests in `src/connect.rs`. `--resource` is tested there too: `auto` with a real server (the token command gets `ATTENUO_RESOURCE`, `token exchange` binds the token, the proxy accepts it), a token bound to no endpoint or not an attenuo token (exit 1, and a warning with `--allow-unbound-token`) and a server under `"required"` (the hint), a `--resource` for another endpoint and a token file bound to another one (exit 1 before anything starts), and metadata that must not be used: another host, another endpoint, a trailing `/`, control characters, a `resource` that is not a string, a body that is not JSON, a member twice, a compressed body, one over 64 KiB (with a `Content-Length`, chunked with none, and a `Content-Length` alone), a redirect, a `202`, a `404` and a `500`. The checks of the values, the hints and the judging of a token's resources are unit tests in `src/resource.rs`.
