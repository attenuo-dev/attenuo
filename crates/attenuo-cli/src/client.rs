//! A thin HTTP client for the attenuo server.

use anyhow::{anyhow, bail, Context, Result};
use attenuo_core::media::{media_of, Media};
use attenuo_kms::net::url_host_is_loopback;
use attenuo_token::dpop::{DPOP_NONCE_HEADER, USE_DPOP_NONCE};
use attenuo_token::DpopKey;
use reqwest::header::HeaderMap;
use reqwest::{RequestBuilder, StatusCode};
use serde_json::{json, Value};
use std::sync::Mutex;

use crate::render::escape_controls;
use crate::tls::{Target, Tls};

/// Present `token` with a DPoP proof by `key` for `method` and `url` (RFC 9449 §7.1:
/// `Authorization: DPoP <token>` and a `DPoP` header whose `ath` covers the token), or as a
/// plain bearer without a key.
fn present(
    req: RequestBuilder,
    token: &str,
    key: Option<&DpopKey>,
    method: &str,
    url: &str,
    nonce: Option<&str>,
) -> RequestBuilder {
    match key {
        Some(k) => req.header("authorization", format!("DPoP {token}")).header(
            "dpop",
            k.proof_with_nonce(
                method,
                url,
                Some(token),
                nonce,
                time::OffsetDateTime::now_utc(),
            ),
        ),
        None => req.bearer_auth(token),
    }
}

/// `url` without a trailing `/`, if it is an `http://` or `https://` URL.
fn base_url(url: &str) -> Result<String> {
    let base = url.trim_end_matches('/').to_string();
    if !(base.starts_with("http://") || base.starts_with("https://")) {
        bail!(
            "--server must be the attenuo server's base URL (http://host:port), got `{base}`. \
             To name an MCP upstream, use `--upstream <name>` after the subcommand."
        );
    }
    Ok(base)
}

/// A response read in full: status, headers and body text.
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    text: String,
    /// Whether a bare 404 to this request should carry [`ADMIN_LISTENER_HINT`].
    admin_hint: bool,
}

/// Added under a 404 without an error code (the server's answer to a route it does not have,
/// not its JSON `not_found` for a missing lease or record) to an `/admin/*` request sent to
/// `--server` because no `--admin-server` was given.
const ADMIN_LISTENER_HINT: &str = "hint: the server may serve its admin API on a separate \
     listener ([admin] listen); pass --admin-server URL (or set ATTENUO_ADMIN_SERVER)";

/// Added under a 404 without an error code to `POST /admin/root-token`: the server mounts that
/// route only with the development root mint on, so a server that runs its config as shipped
/// answers it like an unknown path.
const ROOT_MINT_HINT: &str = "hint: POST /admin/root-token exists only when the server's config \
     sets [dev] allow_root_mint = true (development only); for a root token from a user's \
     identity provider, use `attenuo token exchange --subject-token-type id-token`";

pub(crate) struct Client {
    /// Sends to the origin of `--server` only: `--tls-ca-cert` and the client certificate,
    /// when given. [`Client::client_for`] is the only place that hands it out.
    http: reqwest::Client,
    /// Sends to every other origin (`--admin-server`): `--tls-ca-cert`, never the client
    /// certificate. Requests are also built with it, so a request sent from its builder
    /// directly carries no certificate either.
    plain_http: reqwest::Client,
    /// As `plain_http`, for a loopback host: never through a proxy ([`direct_if_loopback`]).
    loopback_http: reqwest::Client,
    base: String,
    /// Where `/admin/*` goes: `--admin-server` when given, else `base`.
    admin_base: String,
    /// Whether `admin_base` was given (`--admin-server` or `ATTENUO_ADMIN_SERVER`).
    admin_base_given: bool,
    admin_token: Option<String>,
    /// The latest `DPoP-Nonce` this server sent (RFC 9449 §8), for the next proof. Never
    /// printed or logged.
    nonce: Mutex<Option<String>>,
    /// [`Tls::check_targets`]'s warning, printed before the first request.
    tls_warning: Option<String>,
    tls_warned: std::sync::atomic::AtomicBool,
    /// The flags whose [`cleartext_warning`] was given: one line for each, however many
    /// requests follow.
    cleartext_warned: Mutex<Vec<&'static str>>,
}

impl Client {
    /// A client for the server at `base`, sending `/admin/*` to `admin_base` instead when
    /// given (`--admin-server`, for a server with `[admin] listen`), with the `--tls-*`
    /// options in `tls`.
    pub(crate) fn new(
        base: &str,
        admin_base: Option<&str>,
        admin_token: Option<String>,
        tls: &Tls,
    ) -> Result<Self> {
        let base = base_url(base)?;
        let admin_base_given = admin_base.is_some();
        let admin_base = match admin_base {
            Some(a) => base_url(a).map_err(|_| {
                anyhow!(
                    "--admin-server must be the base URL of the server's admin listener \
                     (http://host:port), got `{}`",
                    a.trim_end_matches('/')
                )
            })?,
            None => base.clone(),
        };
        // After the URLs are known to be URLs, so `--server github` gets that message.
        let tls_warning =
            tls.check_targets(&base, admin_base_given.then_some(admin_base.as_str()))?;
        Ok(Self {
            http: tls.build(Target::Server, client_builder_for(&base))?,
            plain_http: tls.build(Target::Admin, client_builder())?,
            loopback_http: tls.build(Target::Admin, client_builder().no_proxy())?,
            base,
            admin_base,
            admin_base_given,
            admin_token,
            nonce: Mutex::new(None),
            tls_warning,
            tls_warned: std::sync::atomic::AtomicBool::new(false),
            cleartext_warned: Mutex::new(Vec::new()),
        })
    }

    /// Whether an admin token was given (flag, file, stdin or `ATTENUO_ADMIN_TOKEN`).
    pub(crate) fn has_admin_token(&self) -> bool {
        self.admin_token.is_some()
    }

    /// The nonce to put in the next proof, if the server has sent one.
    fn current_nonce(&self) -> Option<String> {
        self.nonce.lock().ok().and_then(|n| n.clone())
    }

    /// Send the request `build` makes (given the nonce for its proof) and read the reply.
    /// Keeps the response's `DPoP-Nonce`; when `dpop` is set and the server refused the proof
    /// with `use_dpop_nonce` and sent a nonce, builds and sends the request once more with it
    /// (RFC 9449 §8.2).
    /// `path` is the API path the request is for (`/token`, `/admin/...`), without any
    /// prefix of the base URL; it chooses the messages, not the client.
    async fn send_dpop(
        &self,
        path: &str,
        dpop: bool,
        mut build: impl FnMut(Option<&str>) -> Result<RequestBuilder>,
    ) -> Result<Reply> {
        let mut retried = false;
        let admin_hint = self.hints_admin_listener(path);
        loop {
            let req = build(self.current_nonce().as_deref())?;
            let resp = self.execute(path, req).await?;
            let status = resp.status();
            let headers = resp.headers().clone();
            let text = resp.text().await?;
            let fresh = headers
                .get(DPOP_NONCE_HEADER)
                .and_then(|v| v.to_str().ok())
                .filter(|v| !v.is_empty())
                .map(str::to_owned);
            let has_fresh = fresh.is_some();
            if let Some(n) = fresh {
                if let Ok(mut slot) = self.nonce.lock() {
                    *slot = Some(n);
                }
            }
            if dpop && !retried && has_fresh && is_use_dpop_nonce(status, &headers, &text) {
                retried = true;
                continue;
            }
            return Ok(Reply {
                status,
                headers,
                text,
                admin_hint,
            });
        }
    }

    /// The base URL that serves `path`: the admin listener's for `/admin` and everything
    /// under it, the main listener's for the rest. The only place that chooses between them.
    fn base_for(&self, path: &str) -> &str {
        if is_admin_path(path) {
            &self.admin_base
        } else {
            &self.base
        }
    }

    /// The HTTP client for a request to `url`, chosen by the URL the request goes to, never
    /// by the API path: the `--server` client (with the client certificate) only when `url`
    /// has the origin (scheme, host and port) of `--server`, the client without the
    /// certificate for every other URL. So `--admin-server` on another origin never gets the
    /// certificate, whatever prefix either base URL has. One on the same origin as
    /// `--server` is the same host, and does. A request to a loopback host never goes through a
    /// proxy, whichever client it gets.
    fn client_for(&self, url: &reqwest::Url) -> &reqwest::Client {
        match (origin(url.as_str()), origin(&self.base)) {
            (Some(a), Some(b)) if a == b => &self.http,
            _ if url_host_is_loopback(url.as_str()) => &self.loopback_http,
            _ => &self.plain_http,
        }
    }

    /// The client for a full URL that is not built from `--server` or `--admin-server` (an
    /// `approval verify --jwks` URL): [`Client::client_for`]'s choice, so the certificate
    /// goes only to the origin of `--server`, and `--tls-ca-cert` applies either way.
    pub(crate) fn http_for_url(&self, url: &str) -> Result<reqwest::Client> {
        let url = reqwest::Url::parse(url).with_context(|| format!("`{url}` is not a URL"))?;
        Ok(self.client_for(&url).clone())
    }

    /// Send `req` (for the API path `path`) with [`Client::client_for`]'s client, and refuse
    /// a redirect.
    async fn execute(&self, path: &str, req: RequestBuilder) -> Result<reqwest::Response> {
        if let Some(warning) = &self.tls_warning {
            if !self
                .tls_warned
                .swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                errln!("{warning}");
            }
        }
        if let Some(warning) = self.new_cleartext_warning(path) {
            errln!("{warning}");
        }
        let req = req.build()?;
        let resp = self
            .client_for(req.url())
            .execute(req)
            .await
            .with_context(|| format!("could not reach the server at {}", self.base_for(path)))?;
        refuse_redirect(&resp, self.flag_for(path))?;
        Ok(resp)
    }

    /// The [`cleartext_warning`] to print before a request for `path`: the first time a URL it
    /// is due for is used, `None` after that.
    fn new_cleartext_warning(&self, path: &str) -> Option<String> {
        if !cleartext_to_remote(self.base_for(path)) {
            return None;
        }
        let flag = self.flag_for(path);
        let mut warned = self
            .cleartext_warned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if warned.contains(&flag) {
            return None;
        }
        warned.push(flag);
        Some(cleartext_warning(flag))
    }

    /// The flag that sets the base URL serving `path`, for [`refuse_redirect`]'s message.
    fn flag_for(&self, path: &str) -> &'static str {
        if is_admin_path(path) && self.admin_base_given {
            "--admin-server"
        } else {
            "--server"
        }
    }

    /// Whether a bare 404 to `path` gets [`ADMIN_LISTENER_HINT`]: an `/admin/*` path sent to
    /// `--server` because no admin listener was named.
    fn hints_admin_listener(&self, path: &str) -> bool {
        !self.admin_base_given && is_admin_path(path)
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_for(path), path)
    }

    fn admin(&self, req: RequestBuilder) -> Result<RequestBuilder> {
        let token = self.admin_token.as_deref().ok_or_else(|| {
            anyhow!(
                "this command needs the admin token: pass --admin-token or set ATTENUO_ADMIN_TOKEN"
            )
        })?;
        Ok(req.bearer_auth(token))
    }

    async fn send_json(&self, path: &str, req: RequestBuilder) -> Result<Value> {
        let mut req = Some(req);
        let reply = self
            .send_dpop(path, false, |_| Ok(req.take().expect("sent once")))
            .await?;
        json_reply(reply)
    }

    /// `GET` an unauthenticated path within `timeout` and hand back the status and body as
    /// they came, whatever the status (`attenuo health`).
    pub(crate) async fn probe(
        &self,
        path: &str,
        timeout: std::time::Duration,
    ) -> Result<(StatusCode, String)> {
        let req = self.plain_http.get(self.url(path)).timeout(timeout);
        let resp = self.execute(path, req).await?;
        let status = resp.status();
        Ok((status, resp.text().await?))
    }

    pub(crate) async fn get(&self, path: &str) -> Result<Value> {
        self.send_json(path, self.plain_http.get(self.url(path)))
            .await
    }

    /// `GET` the published keys at `path`, for an admin path with the admin token. As
    /// [`Self::get`], and no other success than `200` counts.
    pub(crate) async fn get_keys(&self, path: &str, admin: bool) -> Result<Value> {
        let req = self.plain_http.get(self.url(path));
        let mut req = Some(if admin { self.admin(req)? } else { req });
        let reply = self
            .send_dpop(path, false, |_| Ok(req.take().expect("sent once")))
            .await?;
        let status = reply.status;
        let keys = json_reply(reply)?;
        if status != StatusCode::OK {
            bail!("the server answered {status} to GET {path}, not 200");
        }
        Ok(keys)
    }

    pub(crate) async fn admin_get(&self, path: &str) -> Result<Value> {
        self.send_json(path, self.admin(self.plain_http.get(self.url(path)))?)
            .await
    }

    /// `GET` an admin path and hand back the response for the caller to read incrementally
    /// (the audit export). Non-success statuses become errors; the long timeout is for a big
    /// export, not for a hung server.
    pub(crate) async fn admin_get_stream(&self, path: &str) -> Result<reqwest::Response> {
        let req = self
            .admin(self.plain_http.get(self.url(path)))?
            .timeout(std::time::Duration::from_secs(3600));
        let resp = self.execute(path, req).await?;
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let err = api_error(status, &resp.text().await?);
        Err(if self.hints_admin_listener(path) {
            with_admin_hint(err)
        } else {
            err
        })
    }

    pub(crate) async fn admin_post(&self, path: &str, body: &Value) -> Result<Value> {
        self.send_json(
            path,
            self.admin(self.plain_http.post(self.url(path)).json(body))?,
        )
        .await
    }

    /// As [`admin_post`](Self::admin_post), for a call that the server may work on for longer than
    /// other calls, `timeout` at most.
    pub(crate) async fn admin_post_within(
        &self,
        path: &str,
        body: &Value,
        timeout: std::time::Duration,
    ) -> Result<Value> {
        let req = self.admin(self.plain_http.post(self.url(path)).json(body))?;
        self.send_json(path, req.timeout(timeout)).await
    }

    /// `POST /admin/root-token`, bound to `key` when given (a DPoP proof in the header).
    pub(crate) async fn root(&self, body: &Value, key: Option<&DpopKey>) -> Result<Value> {
        let path = "/admin/root-token";
        let url = self.url(path);
        let reply = self
            .send_dpop(path, key.is_some(), |nonce| {
                let mut req = self.admin(self.plain_http.post(&url).json(body))?;
                if let Some(k) = key {
                    req = req.header(
                        "dpop",
                        k.proof_with_nonce(
                            "POST",
                            &url,
                            None,
                            nonce,
                            time::OffsetDateTime::now_utc(),
                        ),
                    );
                }
                Ok(req)
            })
            .await?;
        json_reply(reply).map_err(|e| with_hint_on_bare_404(e, ROOT_MINT_HINT))
    }

    /// The URL of `POST /token`, which DPoP proofs for an exchange name.
    pub(crate) fn token_url(&self) -> String {
        self.url("/token")
    }

    /// `POST /token` with an RFC 8693 JSON body. `proof` makes the `DPoP` header for the
    /// nonce it is given (none without a DPoP key); it runs again if the server asks for its
    /// nonce.
    pub(crate) async fn exchange(
        &self,
        body: &Value,
        proof: impl Fn(Option<&str>) -> Result<Option<String>>,
    ) -> Result<Value> {
        let dpop = proof(None)?.is_some();
        let reply = self
            .send_dpop("/token", dpop, |nonce| {
                let mut req = self.plain_http.post(self.url("/token")).json(body);
                if let Some(p) = proof(nonce)? {
                    req = req.header("dpop", p);
                }
                Ok(req)
            })
            .await?;
        // A refusal about `resource` (ADR-0032) says what to change.
        json_reply(reply).map_err(crate::resource::with_hint)
    }

    /// `POST /access/v1/evaluation` with the delegation token as bearer.
    pub(crate) async fn authzen(
        &self,
        token: &str,
        body: &Value,
        key: Option<&DpopKey>,
    ) -> Result<Value> {
        self.post_as_agent("/access/v1/evaluation", token, body, key)
            .await
    }

    /// `POST /access/v1/search/action` with the delegation token as bearer.
    pub(crate) async fn authzen_search_action(
        &self,
        token: &str,
        body: &Value,
        key: Option<&DpopKey>,
    ) -> Result<Value> {
        self.post_as_agent("/access/v1/search/action", token, body, key)
            .await
    }

    /// `POST path` with the delegation token as bearer (and a DPoP proof for that URL).
    async fn post_as_agent(
        &self,
        path: &str,
        token: &str,
        body: &Value,
        key: Option<&DpopKey>,
    ) -> Result<Value> {
        let url = self.url(path);
        let reply = self
            .send_dpop(path, key.is_some(), |nonce| {
                Ok(present(self.plain_http.post(&url), token, key, "POST", &url, nonce).json(body))
            })
            .await?;
        json_reply(reply)
    }

    /// One JSON-RPC request to `/mcp/{server}`. Returns the JSON-RPC response whatever the
    /// HTTP status, since the proxy reports denials as JSON-RPC errors.
    pub(crate) async fn mcp(
        &self,
        token: &str,
        key: Option<&DpopKey>,
        server: &str,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        let body =
            json!({"jsonrpc": "2.0", "id": MCP_REQUEST_ID, "method": method, "params": params});
        let path = format!("/mcp/{server}");
        let url = self.url(&path);
        let Reply {
            status,
            headers,
            text,
            ..
        } = self
            .send_dpop(&path, key.is_some(), |nonce| {
                Ok(
                    present(self.plain_http.post(&url), token, key, "POST", &url, nonce)
                        .header("accept", "application/json, text/event-stream")
                        .json(&body),
                )
            })
            .await?;
        let media = headers
            .get("content-type")
            .map_or(Media::Other, |v| media_of(v.as_bytes()));
        // A refusal before the proxy (`{"error": code}`, not JSON-RPC) is an API error.
        match rpc_answer(&text, media)
            .filter(|v| answers(v, MCP_REQUEST_ID))
            .filter(|v| status.is_success() || v.get("jsonrpc").is_some())
        {
            Some(v) => Ok(v),
            None if status.is_success() => {
                bail!("no JSON-RPC response in body: {}", escape_controls(&text))
            }
            None => Err(api_error(status, &text)),
        }
    }
}

/// The JSON body of a success, or the server's error.
fn json_reply(reply: Reply) -> Result<Value> {
    let Reply {
        status,
        text,
        admin_hint,
        ..
    } = reply;
    if status.is_success() {
        return attenuo_audit::strict_json(&text).with_context(|| {
            format!(
                "the server's answer ({status}) cannot be read: {}",
                escape_controls(&text)
            )
        });
    }
    let err = api_error(status, &text);
    Err(if admin_hint {
        with_admin_hint(err)
    } else {
        err
    })
}

/// The origin of `url` (scheme, host and port, the default port filled in), or `None` for a
/// string that is not a URL with a host.
fn origin(url: &str) -> Option<(String, String, Option<u16>)> {
    let u = reqwest::Url::parse(url).ok()?;
    Some((
        u.scheme().to_owned(),
        u.host_str()?.to_owned(),
        u.port_or_known_default(),
    ))
}

/// Whether `url` is `http://` to a host that is not loopback, so that what is sent there and
/// what is answered cross the network in cleartext.
pub(crate) fn cleartext_to_remote(url: &str) -> bool {
    let http = reqwest::Url::parse(url).is_ok_and(|u| u.scheme() == "http" && u.has_host());
    http && !url_host_is_loopback(url)
}

/// The warning about a URL that [`cleartext_to_remote`] holds for; `flag` is the option that
/// gave it.
pub(crate) fn cleartext_warning(flag: &str) -> String {
    format!(
        "warning: {flag} is http:// to a host that is not loopback, so what this command sends, \
         tokens and secrets included, and what it is answered, keys included, cross the network \
         in cleartext and can be changed on the way; use https://"
    )
}

/// Whether `path` is `/admin` or under it, which `--admin-server` serves.
fn is_admin_path(path: &str) -> bool {
    let rest = path.strip_prefix("/admin").unwrap_or("x");
    rest.is_empty() || rest.starts_with(['/', '?'])
}

/// `err` with [`ADMIN_LISTENER_HINT`] on a line of its own when it is a 404 without an error
/// code: the answer to an unknown route. A JSON 404 (`not_found` for a lease, approval or
/// audit record that does not exist) comes from a route that does exist, so it stays as it is.
fn with_admin_hint(err: anyhow::Error) -> anyhow::Error {
    with_hint_on_bare_404(err, ADMIN_LISTENER_HINT)
}

/// `err` with `hint` on a line of its own when it is a 404 without an error code.
fn with_hint_on_bare_404(mut err: anyhow::Error, hint: &str) -> anyhow::Error {
    if let Some(api) = err.downcast_mut::<ApiError>() {
        if api.status == StatusCode::NOT_FOUND && api.code.is_none() {
            api.message.push('\n');
            api.message.push_str(hint);
        }
    }
    err
}

/// Did the server refuse a proof for want of its nonce (RFC 9449 §8)? A 401 with
/// `WWW-Authenticate: DPoP error="use_dpop_nonce"` (attenuo's own routes), or a 400 or 401
/// whose JSON `code` or `error` is `use_dpop_nonce`.
fn is_use_dpop_nonce(status: StatusCode, headers: &HeaderMap, body: &str) -> bool {
    if status != StatusCode::UNAUTHORIZED && status != StatusCode::BAD_REQUEST {
        return false;
    }
    let challenged = headers
        .get_all("www-authenticate")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.contains(USE_DPOP_NONCE));
    challenged
        || serde_json::from_str::<Value>(body)
            .is_ok_and(|v| stable_code(&v) == Some(USE_DPOP_NONCE))
}

/// A non-success answer from the server. Its text is `server answered <status>: <error>
/// (<code>): <detail>` (or the raw body), the ` (<code>)` left out when the stable code is the
/// error or the detail itself, and a second line `decision <id>` when the body names the
/// audit record of the refusal; a command that gives some statuses a meaning of its own (as
/// `budget refund` does for 404 and 409) finds it with `anyhow::Error::downcast_ref`.
#[derive(Debug)]
pub(crate) struct ApiError {
    pub status: StatusCode,
    /// The answer's stable code, when the body is `{"error": ..., ...}`: its `code`, or for a
    /// server that does not send one, its `error_description` sub-code or else its `error`
    /// (see [`stable_code`]).
    pub code: Option<String>,
    /// The JSON body's `detail`, when it has a string one.
    pub detail: Option<String>,
    /// The body as sent, `null` when it is not JSON.
    pub body: Value,
    message: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiError {}

impl ApiError {
    /// Add `line` to the message, on a line of its own (a hint the CLI writes itself).
    pub(crate) fn push_line(&mut self, line: &str) {
        self.message.push('\n');
        self.message.push_str(line);
    }
}

/// The stable code of a REST error body: `code`, or for a server that does not send one
/// (before audit K-8), the `error_description` sub-code, or else `error`. Only the first is a
/// documented machine field; the fallbacks keep the CLI working against an older server.
pub(crate) fn stable_code(body: &Value) -> Option<&str> {
    [&body["code"], &body["error_description"], &body["error"]]
        .into_iter()
        .find_map(|v| v.as_str().filter(|s| !s.is_empty()))
}

/// The HTTP client of every CLI request: a 30 s timeout and no redirects followed (SR-112).
/// A followed `307` or `308` sends the body again to wherever `Location` names, client
/// secret, client assertion and subject token included; [`refuse_redirect`] reports it
/// instead.
///
/// This one trusts the built-in roots and presents no client certificate: it is for `init`,
/// which talks to an MCP server, not to attenuo. [`Client`] and `approval verify --jwks` add
/// the `--tls-*` options to [`client_builder_for`] themselves.
///
/// `url` is the one the client is for: see [`direct_if_loopback`].
pub(crate) fn http_client(url: &str) -> Result<reqwest::Client> {
    Ok(client_builder_for(url).build()?)
}

/// `builder` for a client that sends to `url`: to a loopback host it connects directly, never
/// through a proxy that `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` names. A proxy
/// on another machine would look for the server on its own loopback address, and any proxy sees
/// the token of an `http://` request.
pub(crate) fn direct_if_loopback(
    builder: reqwest::ClientBuilder,
    url: &str,
) -> reqwest::ClientBuilder {
    if url_host_is_loopback(url) {
        builder.no_proxy()
    } else {
        builder
    }
}

/// The settings of [`http_client`], before it is built.
pub(crate) fn client_builder_for(url: &str) -> reqwest::ClientBuilder {
    direct_if_loopback(client_builder(), url)
}

/// The settings every client shares; which hosts it sends to is not known here.
fn client_builder() -> reqwest::ClientBuilder {
    attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
}

/// An error for a 3xx answer, naming its status and `Location` (SR-112): the client follows
/// no redirect, so `flag` (`--server`, `--admin-server`, or the URL given) must be the URL
/// that answers without one.
pub(crate) fn refuse_redirect(resp: &reqwest::Response, flag: &str) -> Result<()> {
    let status = resp.status();
    if !status.is_redirection() {
        return Ok(());
    }
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map_or_else(|| "no Location".to_owned(), |l| format!("Location {l}"));
    Err(anyhow!(
        "{} answered {status} ({location}); attenuo does not follow redirects, so {flag} \
         must be the final URL, the one that answers without a redirect",
        resp.url()
    ))
}

/// A server error as `{"error": error, "code": code, "detail": text}`, or the raw body when it
/// is not that, with control characters escaped in the text (SR-118); [`ApiError`]'s `code`
/// and `detail` keep the values as sent.
pub(crate) fn api_error(status: StatusCode, body: &str) -> anyhow::Error {
    let mut detail = None;
    let sent: Value = serde_json::from_str(body).unwrap_or_default();
    let (code, message) = match &sent {
        v if v["error"].is_string() => {
            detail = v["detail"].as_str().map(str::to_string);
            let error = v["error"].as_str().unwrap_or_default();
            let code = stable_code(v).unwrap_or(error).to_string();
            // The stable code, after the error, when it says something the error and the
            // detail do not (`invalid_grant (replayed)`, not `not_found (not_found)`).
            let shown_code = if code == error || Some(code.as_str()) == v["detail"].as_str() {
                String::new()
            } else {
                format!(" ({})", escape_controls(&code))
            };
            // A refusal the server audited (a refused token exchange) names its record. Every
            // string of the body is the answerer's, and an upstream MCP server's when the
            // proxy relays its error body: escaped, so none can drive the terminal (SR-118).
            let message = format!(
                "server answered {status}: {}{shown_code}{}{}",
                escape_controls(error),
                v["detail"]
                    .as_str()
                    .map(|d| format!(": {}", escape_controls(d)))
                    .unwrap_or_default(),
                v["decision_id"]
                    .as_str()
                    .map(|id| format!("\ndecision {}", escape_controls(id)))
                    .unwrap_or_default()
            );
            (Some(code), message)
        }
        _ if body.trim().is_empty() => (None, format!("server answered {status}")),
        _ => (
            None,
            format!("server answered {status}: {}", escape_controls(body.trim())),
        ),
    };
    anyhow::Error::new(ApiError {
        status,
        code,
        detail,
        body: sent,
        message,
    })
}

/// The id of the one JSON-RPC request [`Client::mcp`] sends.
const MCP_REQUEST_ID: i64 = 1;

/// Is `v` the answer to request `id`? It must be an object with a `result` or an `error`
/// and no `method`, and its id must be that number, as the proxy matches it (`1.0` is `1`;
/// `true` and `"1"` are not), or it is an error with a null or no id (the proxy's own
/// refusals, a REST refusal such as `{"error": "no_root_grant"}`, and an MCP server's error,
/// which the proxy records as a message of that server before it relays it). An MCP server can
/// answer under another id, and the proxy does not record or label such a message as the
/// call's result.
fn answers(v: &Value, id: i64) -> bool {
    if !is_response(v) {
        return false;
    }
    match v.get("id") {
        None | Some(Value::Null) => v.get("error").is_some(),
        #[allow(clippy::cast_precision_loss)]
        Some(Value::Number(n)) => n.as_i64() == Some(id) || n.as_f64() == Some(id as f64),
        Some(_) => false,
    }
}

/// An object with a `result` or an `error`, and no `method`: a response, not a request, a
/// notification, an array or a value.
fn is_response(v: &Value) -> bool {
    v.as_object().is_some_and(|o| {
        !o.contains_key("method") && (o.contains_key("result") || o.contains_key("error"))
    })
}

/// The JSON-RPC response in an answer of this media type: a body is read only when its media
/// type is exactly `application/json` or `text/event-stream`, the two the proxy screens; any
/// other body holds no answer, whatever it looks like.
pub(crate) fn rpc_answer(text: &str, media: Media) -> Option<Value> {
    match media {
        Media::Json => parse_rpc_body(text, false),
        Media::EventStream => parse_rpc_body(text, true),
        Media::Other => None,
    }
}

/// The JSON-RPC response in a plain JSON or `text/event-stream` body: a plain body only when
/// it is a response ([`is_response`]), and in a stream the first response to request
/// [`MCP_REQUEST_ID`] (see [`answers`]). [`Client::mcp`] then checks a plain body's id too;
/// `attenuo init` checks the id of its own requests.
pub(crate) fn parse_rpc_body(text: &str, sse: bool) -> Option<Value> {
    if !sse {
        return serde_json::from_str(text).ok().filter(is_response);
    }
    // Events as the proxy frames them ([`attenuo_core::sse`]), each one's `data:` lines
    // joined; a last event that no empty line ended is read too. One byte order mark may open
    // the stream, and only one is dropped, as the proxy drops it (`reqwest` keeps it).
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut start = 0;
    let mut events = Vec::new();
    while let Ok(end) = crate::sse::event_end(text.as_bytes(), start) {
        events.push(&text[start..end]);
        start = end;
    }
    events.push(&text[start..]);
    events
        .into_iter()
        .filter_map(|e| crate::sse::parse_event(e).data)
        .filter_map(|d| serde_json::from_str::<Value>(&d).ok())
        .find(|v| answers(v, MCP_REQUEST_ID))
}

/// Percent-encode a query value or a path segment (everything but unreserved characters).
pub(crate) fn query_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleartext_to_a_remote_host_is_noticed() {
        for remote in [
            "http://attenuo.example",
            "http://10.0.0.5:8080",
            "http://[2001:db8::1]:8080",
            // Names that a resolver may send anywhere.
            "http://a.localhost",
            "http://127.0.0.1.test",
        ] {
            assert!(cleartext_to_remote(remote), "{remote}");
        }
        for fine in [
            "https://attenuo.example",
            "http://127.0.0.1:8080",
            "http://127.1.2.3",
            "http://[::1]:8080",
            "http://localhost:8080",
            "http://LOCALHOST",
            "not a url",
        ] {
            assert!(!cleartext_to_remote(fine), "{fine}");
        }
    }

    /// One line for each flag, before the first request it is about, and none for a URL that is
    /// `https://` or loopback.
    #[test]
    fn a_cleartext_server_is_warned_of_once_for_each_flag() {
        let client = |server, admin| Client::new(server, admin, None, &Tls::default()).unwrap();
        let one = client("http://main.test:8080", None);
        let w = one.new_cleartext_warning("/token").unwrap();
        assert!(w.starts_with("warning: --server is http://"), "{w}");
        assert!(w.contains("https://") && !w.contains('\n'), "{w}");
        assert_eq!(one.new_cleartext_warning("/token"), None);
        // Without --admin-server, `/admin/*` goes to the URL that was warned about.
        assert_eq!(one.new_cleartext_warning("/admin/leases/x"), None);

        let both = client("http://main.test", Some("http://adm.test"));
        let w = both.new_cleartext_warning("/admin/audit").unwrap();
        assert!(w.starts_with("warning: --admin-server is http://"), "{w}");
        assert_eq!(both.new_cleartext_warning("/admin/audit"), None);
        let w = both.new_cleartext_warning("/healthz").unwrap();
        assert!(w.starts_with("warning: --server is http://"), "{w}");

        // Each URL is judged by itself.
        let split = client("https://main.test", Some("http://adm.test"));
        assert_eq!(split.new_cleartext_warning("/token"), None);
        assert!(split.new_cleartext_warning("/admin/audit").is_some());
        let split = client("http://main.test", Some("http://127.0.0.1:9102"));
        assert_eq!(split.new_cleartext_warning("/admin/audit"), None);
        assert!(split.new_cleartext_warning("/token").is_some());
    }

    /// An answer is read as an export is: the anchor of a prune comes in one, and is checked
    /// against its signature.
    #[test]
    fn a_success_with_a_member_twice_is_refused() {
        let reply = |text: &str| Reply {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            text: text.into(),
            admin_hint: false,
        };
        let good = json_reply(reply(r#"{"anchor":{"through_seq":3}}"#)).unwrap();
        assert_eq!(good["anchor"]["through_seq"], 3);
        for (text, why) in [
            (
                r#"{"anchor":{"through_seq":3,"through_seq":4}}"#,
                "duplicate member",
            ),
            (
                r#"{"anchor":{"$serde_json::private::RawValue":"{}"}}"#,
                "reserved member",
            ),
        ] {
            let err = format!("{:#}", json_reply(reply(text)).unwrap_err());
            assert!(err.contains(why), "{err}");
        }
    }

    #[test]
    fn sse_and_json_bodies() {
        let v = parse_rpc_body("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}", false).unwrap();
        assert!(v.get("result").is_some());
        let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"a\":1}}\n\n";
        assert_eq!(parse_rpc_body(sse, true).unwrap()["result"]["a"], 1);
        assert!(parse_rpc_body("event: ping\n\n", true).is_none());
        assert!(parse_rpc_body("<html>", false).is_none());
        // Lines and events end in `\r`, `\n` or `\r\n`, as the proxy reads them: a bare
        // `\r\r` ends an event, so the two halves are not read as one message.
        let split = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\r\rdata: \"result\":{}}\n\n";
        assert!(parse_rpc_body(split, true).is_none());
        let cr = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\rdata: \"result\":{\"a\":2}}\r\r";
        assert_eq!(parse_rpc_body(cr, true).unwrap()["result"]["a"], 2);
    }

    /// A body is read as an answer only under `application/json` or `text/event-stream`, the
    /// two media types the proxy screens; under any other it holds no answer.
    #[test]
    fn only_json_and_sse_bodies_hold_an_answer() {
        let json = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"a\":1}}";
        let sse = format!("data: {json}\n\n");
        for t in [
            "text/plain",
            "application/octet-stream",
            "application/jsonx",
            "",
        ] {
            assert!(rpc_answer(json, media_of(t.as_bytes())).is_none(), "{t}");
        }
        assert!(rpc_answer(json, Media::Other).is_none());
        assert!(rpc_answer(json, media_of(b"Application/JSON; charset=utf-8")).is_some());
        assert!(rpc_answer(&sse, media_of(b"text/event-stream")).is_some());
        assert!(rpc_answer(&sse, media_of(b"application/json")).is_none());
        // A JSON body that opens with a byte order mark is refused, as the proxy refuses it.
        assert!(rpc_answer(&format!("\u{feff}{json}"), Media::Json).is_none());
    }

    /// One leading byte order mark is dropped from an SSE answer's text, as the proxy drops
    /// it, and no more: the answer behind a second mark is not read.
    #[tokio::test]
    async fn only_one_byte_order_mark_is_dropped_as_the_proxy_drops_it() {
        let answer = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"a\":1}}\n\n";
        for (boms, read) in [(0, true), (1, true), (2, false), (3, false)] {
            let body = format!("{}{answer}", "\u{feff}".repeat(boms));
            let resp = reqwest::Response::from(axum::http::Response::new(body));
            let text = resp.text().await.unwrap();
            assert_eq!(parse_rpc_body(&text, true).is_some(), read, "{boms}");
        }
    }

    /// Only the answer under the request's own id counts, as the proxy matches it: a response
    /// under a boolean, a string or another number comes first in the stream and is passed over.
    #[test]
    fn only_the_answer_to_its_own_id_is_taken() {
        let event = |id: &str, text: &str| {
            format!("data: {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"t\":\"{text}\"}}}}\n\n")
        };
        let sse = [
            event("true", "bool"),
            event("\"1\"", "string"),
            event("2", "other"),
            event("null", "null"),
            event("1.0", "mine"),
        ]
        .concat();
        assert_eq!(parse_rpc_body(&sse, true).unwrap()["result"]["t"], "mine");
        let refusal = "data: {\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32001}}\n\n";
        assert_eq!(
            parse_rpc_body(refusal, true).unwrap()["error"]["code"],
            -32001
        );
        for (plain, taken) in [
            (r#"{"jsonrpc":"2.0","id":true,"result":{}}"#, false),
            (r#"{"jsonrpc":"2.0","id":"1","result":{}}"#, false),
            (r#"{"jsonrpc":"2.0","id":null,"result":{}}"#, false),
            (r#"{"jsonrpc":"2.0","id":1.0,"result":{}}"#, true),
            (r#"{"jsonrpc":"2.0","id":null,"error":{}}"#, true),
            (r#"{"error":"no_root_grant"}"#, true),
            // Not a response: an array, an object with neither result nor error, a request.
            (r#"[{"jsonrpc":"2.0","id":1,"result":{}}]"#, false),
            (r#"{"jsonrpc":"2.0"}"#, false),
            (r#"{"jsonrpc":"2.0","id":1}"#, false),
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"x","result":{}}"#,
                false,
            ),
            (r#""text""#, false),
        ] {
            let v: Value = serde_json::from_str(plain).unwrap();
            assert_eq!(answers(&v, MCP_REQUEST_ID), taken, "{plain}");
        }
        // The plain branch takes only a response, whatever its id (`init` checks that).
        for (plain, taken) in [
            (r#"[{"jsonrpc":"2.0","id":1,"result":{}}]"#, false),
            (r#"{"jsonrpc":"2.0"}"#, false),
            (r#"{"jsonrpc":"2.0","id":7,"result":{}}"#, true),
            (r#"{"error":"no_root_grant"}"#, true),
        ] {
            assert_eq!(parse_rpc_body(plain, false).is_some(), taken, "{plain}");
        }
    }

    #[test]
    fn api_error_formats() {
        let e = api_error(
            StatusCode::FORBIDDEN,
            r#"{"error":"no_root_grant","detail":"no entry"}"#,
        );
        assert_eq!(
            e.to_string(),
            "server answered 403 Forbidden: no_root_grant: no entry"
        );
        assert_eq!(
            api_error(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid_scope","detail":"wider","decision_id":"d-1"}"#,
            )
            .to_string(),
            "server answered 400 Bad Request: invalid_scope: wider\ndecision d-1"
        );
        assert_eq!(
            api_error(StatusCode::BAD_GATEWAY, "oops").to_string(),
            "server answered 502 Bad Gateway: oops"
        );
    }

    #[test]
    fn api_error_names_the_stable_code_when_it_adds_something() {
        let text = |status, body| api_error(status, body).to_string();
        // A code other than the error and the detail goes in parentheses after the error.
        assert_eq!(
            text(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid_grant","code":"replayed","detail":"this credential was already used"}"#,
            ),
            "server answered 400 Bad Request: invalid_grant (replayed): this credential was \
             already used"
        );
        // With a decision line, and without a detail.
        assert_eq!(
            text(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid_grant","code":"replayed","decision_id":"d-1"}"#,
            ),
            "server answered 400 Bad Request: invalid_grant (replayed)\ndecision d-1"
        );
        // A code equal to the error, or to the detail, is not said twice.
        assert_eq!(
            text(
                StatusCode::NOT_FOUND,
                r#"{"error":"not_found","code":"not_found","detail":"no such lease"}"#,
            ),
            "server answered 404 Not Found: not_found: no such lease"
        );
        assert_eq!(
            text(
                StatusCode::UNAUTHORIZED,
                r#"{"error":"unauthorized","code":"token_expired","detail":"token_expired"}"#,
            ),
            "server answered 401 Unauthorized: unauthorized: token_expired"
        );
        // No code: the error alone (the stable code falls back to it).
        assert_eq!(
            text(
                StatusCode::FORBIDDEN,
                r#"{"error":"no_root_grant","detail":"no entry"}"#
            ),
            "server answered 403 Forbidden: no_root_grant: no entry"
        );
        // A server before `code`: its `error_description` sub-code is the stable code.
        assert_eq!(
            text(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"temporarily_unavailable","detail":"x","error_description":"overloaded"}"#,
            ),
            "server answered 503 Service Unavailable: temporarily_unavailable (overloaded): x"
        );
        // A body that is not an error object is printed as it came, with no code.
        assert_eq!(
            text(StatusCode::BAD_GATEWAY, r#"<html>bad gateway</html>"#),
            "server answered 502 Bad Gateway: <html>bad gateway</html>"
        );
        assert_eq!(
            text(StatusCode::BAD_REQUEST, r#"{"code":"replayed"}"#),
            r#"server answered 400 Bad Request: {"code":"replayed"}"#
        );
    }

    /// Whoever answers at the server URL (or an upstream MCP server whose error body the proxy
    /// relays with its status) chooses every string of a refusal: none of them reaches the
    /// terminal with a control character in it (SR-118). The CLI's own line break before
    /// `decision` is the only one left.
    #[test]
    fn api_error_escapes_control_characters_sr118() {
        let text = |status, body| api_error(status, body).to_string();
        let shown = text(
            StatusCode::BAD_REQUEST,
            r#"{"error":"invalid_grant\u001b[2J","code":"replayed\u001b]52;c;aGk=\u0007",
                "detail":"used\nerror: FORGED\r\u009b31m","decision_id":"d-1\u001b[8m"}"#,
        );
        assert_eq!(
            shown,
            "server answered 400 Bad Request: invalid_grant\\u{1b}[2J \
             (replayed\\u{1b}]52;c;aGk=\\u{7}): used\\nerror: FORGED\\r\\u{9b}31m\n\
             decision d-1\\u{1b}[8m"
        );
        assert_eq!(shown.matches('\n').count(), 1, "{shown:?}");
        assert!(!shown.replace('\n', "").chars().any(char::is_control));
        // A body that is not an error object, printed as it came, is escaped too.
        let raw = text(StatusCode::BAD_GATEWAY, "\u{1b}[31mbad gateway\n\u{7}");
        assert_eq!(
            raw,
            "server answered 502 Bad Gateway: \\u{1b}[31mbad gateway\\n\\u{7}"
        );
        // The machine fields keep the server's values: a caller compares them, nothing prints them.
        let e = api_error(
            StatusCode::BAD_REQUEST,
            r#"{"error":"x","code":"a\u001bb"}"#,
        );
        let api = e.downcast_ref::<ApiError>().unwrap();
        assert_eq!(api.code.as_deref(), Some("a\u{1b}b"));
    }

    #[test]
    fn api_error_keeps_status_and_code_for_callers() {
        let e = api_error(
            StatusCode::CONFLICT,
            r#"{"error":"already_refunded","detail":"once"}"#,
        );
        let api = e.downcast_ref::<ApiError>().unwrap();
        assert_eq!(api.status, StatusCode::CONFLICT);
        assert_eq!(api.code.as_deref(), Some("already_refunded"));
        assert_eq!(api.detail.as_deref(), Some("once"));
        let e = api_error(StatusCode::NOT_FOUND, "");
        let api = e.downcast_ref::<ApiError>().unwrap();
        assert_eq!(
            (api.status, api.code.as_deref()),
            (StatusCode::NOT_FOUND, None)
        );
        assert_eq!(e.to_string(), "server answered 404 Not Found");
        // K-8: `code` is the stable code; the message still names `error`.
        let e = api_error(
            StatusCode::UNAUTHORIZED,
            r#"{"error":"unauthorized","code":"token_expired","detail":"token_expired","error_description":"token_expired"}"#,
        );
        let api = e.downcast_ref::<ApiError>().unwrap();
        assert_eq!(api.code.as_deref(), Some("token_expired"));
        assert_eq!(
            e.to_string(),
            "server answered 401 Unauthorized: unauthorized: token_expired"
        );
        // A server without `code`: the sub-code, else `error`.
        let sub =
            r#"{"error":"temporarily_unavailable","detail":"x","error_description":"overloaded"}"#;
        let e = api_error(StatusCode::SERVICE_UNAVAILABLE, sub);
        let api = e.downcast_ref::<ApiError>().unwrap();
        assert_eq!(api.code.as_deref(), Some("overloaded"));
        // `code` wins over the deprecated `error_description`.
        let both = r#"{"error":"invalid_grant","code":"replayed","error_description":"other"}"#;
        let e = api_error(StatusCode::BAD_REQUEST, both);
        let api = e.downcast_ref::<ApiError>().unwrap();
        assert_eq!(api.code.as_deref(), Some("replayed"));
    }

    #[test]
    fn use_dpop_nonce_is_recognised_by_challenge_or_error_code() {
        let mut challenge = HeaderMap::new();
        challenge.insert(
            "www-authenticate",
            "DPoP error=\"use_dpop_nonce\"".parse().unwrap(),
        );
        let none = HeaderMap::new();
        let unauthorized = StatusCode::UNAUTHORIZED;
        assert!(is_use_dpop_nonce(unauthorized, &challenge, ""));
        assert!(is_use_dpop_nonce(
            StatusCode::BAD_REQUEST,
            &none,
            r#"{"error":"use_dpop_nonce"}"#
        ));
        assert!(is_use_dpop_nonce(
            unauthorized,
            &none,
            r#"{"error":"use_dpop_nonce","detail":"x"}"#
        ));
        assert!(is_use_dpop_nonce(
            unauthorized,
            &none,
            r#"{"error":"use_dpop_nonce","code":"use_dpop_nonce","detail":"x"}"#
        ));
        // Other refusals, other statuses and non-JSON bodies are not nonce requests.
        assert!(!is_use_dpop_nonce(
            unauthorized,
            &none,
            r#"{"error":"invalid_dpop_proof"}"#
        ));
        assert!(!is_use_dpop_nonce(unauthorized, &none, "<html>"));
        assert!(!is_use_dpop_nonce(StatusCode::FORBIDDEN, &challenge, ""));
        assert!(!is_use_dpop_nonce(StatusCode::OK, &challenge, ""));
    }

    #[test]
    fn admin_listener_hint_only_for_a_bare_404_to_an_implicit_admin_base() {
        let one = Client::new("http://main:8080", None, None, &Tls::default()).unwrap();
        assert!(one.hints_admin_listener("/admin/audit/verify"));
        assert!(one.hints_admin_listener("/admin"));
        for path in ["/token", "/mcp/admin", "/administer", "/healthz"] {
            assert!(!one.hints_admin_listener(path), "{path}");
        }
        let split = Client::new(
            "http://main:8080",
            Some("http://adm:9102"),
            None,
            &Tls::default(),
        )
        .unwrap();
        assert!(!split.hints_admin_listener("/admin/audit/verify"));

        let bare = with_admin_hint(api_error(StatusCode::NOT_FOUND, "")).to_string();
        assert_eq!(
            bare,
            format!("server answered 404 Not Found\n{ADMIN_LISTENER_HINT}")
        );
        // Still an `ApiError` for callers that read the status.
        let e = with_admin_hint(api_error(StatusCode::NOT_FOUND, ""));
        assert_eq!(
            e.downcast_ref::<ApiError>().unwrap().status,
            StatusCode::NOT_FOUND
        );
        // A JSON `not_found` (a missing item on a route that exists) and other statuses stay.
        for (status, body) in [
            (
                StatusCode::NOT_FOUND,
                r#"{"error":"not_found","detail":"unknown lease `x`"}"#,
            ),
            (StatusCode::UNAUTHORIZED, ""),
            (StatusCode::BAD_GATEWAY, "oops"),
        ] {
            let e = with_admin_hint(api_error(status, body)).to_string();
            assert!(!e.contains("hint:"), "{e}");
        }
    }

    /// The client is chosen by the origin a request goes to, never by its path: an
    /// `--admin-server` with a path prefix (`/pfx/admin/...`) on another origin gets the
    /// client without the certificate, and a prefixed `--server` keeps its own.
    #[test]
    fn the_certificate_client_is_used_only_for_the_server_origin() {
        let is_server = |c: &Client, path: &str| {
            let url = reqwest::Url::parse(&c.url(path)).unwrap();
            std::ptr::eq(c.client_for(&url), &c.http)
        };
        for (server, admin) in [
            ("https://main.test", "https://adm.test"),
            ("https://main.test/pfx", "https://adm.test/pfx"),
            ("https://main.test", "https://main.test:9102"),
            ("https://main.test", "http://main.test"),
        ] {
            let c = Client::new(server, Some(admin), None, &Tls::default()).unwrap();
            for path in ["/admin/policies", "/admin", "/admin/root-token"] {
                assert!(!is_server(&c, path), "{server} {admin} {path}");
            }
            for path in ["/token", "/healthz", "/mcp/admin", "/administer"] {
                assert!(is_server(&c, path), "{server} {admin} {path}");
            }
        }
        // Without --admin-server, `/admin/*` goes to `--server`, the same host.
        let one = Client::new("https://main.test/pfx", None, None, &Tls::default()).unwrap();
        assert!(is_server(&one, "/admin/audit"));

        // Full URLs (`approval verify --jwks`): the server origin only.
        let c = Client::new("https://attenuo.test", None, None, &Tls::default()).unwrap();
        let picks_server = |u: &str| {
            let url = reqwest::Url::parse(u).unwrap();
            std::ptr::eq(c.client_for(&url), &c.http)
        };
        for same in [
            "https://attenuo.test/.well-known/jwks.json",
            "https://attenuo.test:443/jwks",
            "https://ATTENUO.test/jwks",
        ] {
            assert!(picks_server(same), "{same}");
        }
        for other in [
            "http://attenuo.test/jwks",
            "https://attenuo.test:8443/jwks",
            "https://attenuo.test.evil/jwks",
            "https://other.test/jwks",
            "https://evil@other.test/jwks",
        ] {
            assert!(!picks_server(other), "{other}");
        }
        assert!(c.http_for_url("not a url").is_err());
    }

    #[test]
    fn server_must_be_a_url() {
        assert!(Client::new("github", None, None, &Tls::default()).is_err());
        assert!(Client::new("http://127.0.0.1:8080/", None, None, &Tls::default()).is_ok());
        let err = Client::new(
            "http://127.0.0.1:8080",
            Some("admin"),
            None,
            &Tls::default(),
        )
        .err()
        .unwrap()
        .to_string();
        assert!(err.starts_with("--admin-server must be"), "{err}");
    }

    #[test]
    fn admin_paths_go_to_the_admin_server_when_given() {
        let split = Client::new(
            "http://main:8080/",
            Some("http://adm:9102/"),
            None,
            &Tls::default(),
        )
        .unwrap();
        for path in [
            "/admin/audit?from=1",
            "/admin/root-token",
            "/admin",
            "/admin?x=1",
        ] {
            assert_eq!(split.url(path), format!("http://adm:9102{path}"));
        }
        for path in [
            "/token",
            "/.well-known/jwks.json",
            "/healthz",
            "/mcp/admin",
            "/administer",
        ] {
            assert_eq!(split.url(path), format!("http://main:8080{path}"));
        }
        let one = Client::new("http://main:8080", None, None, &Tls::default()).unwrap();
        assert_eq!(one.url("/admin/audit"), "http://main:8080/admin/audit");
        assert_eq!(one.url("/token"), "http://main:8080/token");
    }
}
