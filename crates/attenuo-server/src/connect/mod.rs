//! The pages on which users sign in at the tools behind attenuo (`[connect]`, ADR-0046 section
//! 8), on the main listener: who is signed in, and the state of the user's tools. **Refused at
//! start**: `[connect]` is accepted by no released path ([`crate::config::connect`]), so no server
//! mounts these routes.
//!
//! | Route | What it does |
//! |---|---|
//! | `GET /connect` | the user's tools and their state, or the choice of a sign-in |
//! | `GET /connect/sign-in?with=<name>` | begins a sign-in ([`signed_in`]); `&again=1` asks the provider to show its sign-in again, and `&to=<provider>&e=<note>` is the link the user came with |
//! | `GET /connect/signed-in/{name}` | where the provider of the `[[connect.sign_in]]` entry sends the browser back to |
//! | `GET /connect/to/{provider}?e=<note>` | the link that an agent gets ([`link`]): the page on which the user agrees to connect the tool |
//! | `POST /connect/to/{provider}` | begins a flow ([`flow`]) and shows the link to the tool |
//! | `GET /connect/callback/{provider}` | where the tool sends the browser back to |
//! | `POST /connect/disconnect/{provider}` | ends a connection ([`disconnect`]) |
//! | `POST /connect/sign-out` | ends the session |
//! | `GET /connect/style.css` | the style sheet |
//!
//! `POST /admin/connections/delete` ([`deletion`]) is an operator's: it deletes all connections of a
//! user, after it ended the user's sessions and flows here.
//!
//! The pages of a tenant other than the default are under `/t/{tenant}/connect`.
//!
//! **What a tenant has of its own**: its [`Pages`], made with its state, and its [`Place`] among
//! the sessions of all tenants, which outlives the states built for it. The name of each cookie
//! has the tenant in it, since a `__Host-` cookie has no path of its own and the browser sends it
//! to every tenant. The server's record decides whose a session is.
//!
//! **What the pages do not read**: an `Authorization` header. And nothing outside this module
//! reads their cookies.
//!
//! **Every `POST`** has to pass [`checked_form`]: `Origin` is that of `[server] public_url`,
//! `Sec-Fetch-Site` is `same-origin` when it is sent, the body is a form of at most
//! [`MAX_FORM`] bytes, and it has the token of the session its cookie names.
//!
//! **Every answer** has the headers of [`with_headers`], also one of a layer around the routes, a
//! standby's among them. There is no script on any page.

#[cfg(not(test))]
mod callbacks;
#[cfg(test)]
pub(crate) mod callbacks;
mod deletes;
pub(crate) mod deletion;
#[cfg(not(test))]
mod disconnect;
#[cfg(test)]
pub(crate) mod disconnect;
#[cfg(not(test))]
mod flow;
#[cfg(test)]
pub(crate) mod flow;
mod link;
mod pages;
#[cfg(not(test))]
mod records;
#[cfg(test)]
pub(crate) mod records;
mod sessions;
mod signed_in;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use attenuo_audit::{ConnectionState, CredentialKind as LoginKind, UserConnection};
use attenuo_core::TenantId;
use attenuo_proxy::CredentialKind;
use attenuo_token::UserKeyClaim;
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_json::json;

use crate::cluster::Leadership;
use crate::config::{Config, ConnectSection, ConnectSignIn, IdpConfig};
use crate::idp::{jwks, IdpRegistry};
use crate::oidc_client::places::Lane;
use crate::oidc_client::{
    b64, clear_cookie, cookie, cookie_bytes, derived_value, sha256, Flow, OidcClient, Registration,
};
use crate::routes::admin::constant_time_eq;
use crate::state::AppState;
use crate::tenant::TenantCtx;
use crate::upstream_provider::ProviderClient;
use crate::user_connection::{ends_at, Kept, ProviderSettings, Settings, Who};
#[allow(unused_imports)] // No server makes links yet: the settings are refused at start.
pub(crate) use link::Links;
use link::Whose;
use pages::{Account, Refusal, ToolState};
use records::Refused;
use sessions::{IdDigest, Mark, SettingsDigest, SignedIn};
pub(crate) use sessions::{InForce, Place, Sessions};
use signed_in::{with_cookies, Link, CODES, CODES_TO_A_TOOL};

/// Timeout of each request to an identity provider.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest form, in bytes.
const MAX_FORM: usize = 4 * 1024;
/// The field of a form that holds the token of its session.
const FORM_TOKEN: &str = "csrf";
/// The field of the consent form that holds the digest of the settings it showed.
const FORM_SETTINGS: &str = "settings";
const FORM_TOKEN_LABEL: &[u8] = b"attenuo connect csrf v1\0";
const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// The headers of every answer of the pages. No content from elsewhere, no script, no frame, no
/// form that goes elsewhere. `same-origin` for referrers, because under `no-referrer` a browser
/// sends `Origin: null` with a form.
const HEADERS: [(HeaderName, &str); 6] = [
    (
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; \
         base-uri 'none'",
    ),
    (header::X_FRAME_OPTIONS, "DENY"),
    (header::REFERRER_POLICY, "same-origin"),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (
        HeaderName::from_static("cross-origin-opener-policy"),
        "same-origin",
    ),
    (header::CACHE_CONTROL, "no-store"),
];

/// What the pages of all tenants share: the keys of the sign-ins under way and of the links, the
/// sessions, the callbacks that run now, what is deleted now, and the bound on the records.
pub(crate) struct Connect {
    key: signed_in::Key,
    links: link::LinkKey,
    records: records::Records,
    callbacks: Arc<callbacks::Callbacks>,
    deletes: deletes::Deletes,
    pub(crate) sessions: Sessions,
}

impl Connect {
    /// With new keys and no session: a restart ends all that was.
    pub(crate) fn new(leadership: &Arc<Leadership>) -> Self {
        let leadership = Arc::clone(leadership);
        Self {
            key: signed_in::Key::new(),
            links: link::LinkKey::new(),
            records: records::Records::new(),
            callbacks: callbacks::Callbacks::new(),
            deletes: deletes::Deletes::default(),
            sessions: Sessions::new(Arc::new(move || leadership.serving().map(|(term, _)| term))),
        }
    }

    /// Tests: how many records of the pages could not be written.
    #[cfg(test)]
    pub(crate) fn unwritten(&self) -> u64 {
        self.records.unwritten()
    }
}

/// The pages of one tenant, as its settings in force have them. Made with the tenant's state.
pub(crate) struct Pages {
    shared: Arc<Connect>,
    place: Arc<Place>,
    tenant: String,
    /// What the paths of the pages start with, as a browser sees them: the path of `public_url`
    /// and the tenant's prefix.
    start: String,
    /// What the addresses of the pages start with: `public_url` and the tenant's prefix.
    address: String,
    /// The `Origin` of a form of these pages.
    origin: String,
    entries: Vec<SignIn>,
    tools: Vec<Arc<Tool>>,
    /// What decides where a user's login may go, for all tools of the file.
    logins: Arc<Settings>,
}

/// A `[[connect.sign_in]]` entry.
struct SignIn {
    /// Whose pages it is on.
    tenant: Arc<str>,
    name: String,
    /// The issuer, `user_key_claim` and `tenant` of its `[[idps]]` entry.
    issuer: String,
    claim: UserKeyClaim,
    idp_tenant: Option<String>,
    client_id: String,
    settings: SettingsDigest,
    /// What the cookies of its sign-ins are under, beside the key.
    mark: Mark,
    client: Arc<OidcClient>,
    /// The `[[idps]]` entry as the only one: a token of another provider is refused.
    verifier: IdpRegistry,
    /// The places for the codes that are sent.
    lane: Arc<Lane>,
}

/// A tool a user can have a connection at: an `[[upstream_providers]]` entry that an upstream
/// uses.
struct Tool {
    provider: String,
    upstreams: Vec<String>,
    settings: Arc<ProviderSettings>,
    client: ProviderClient,
    /// Where the tool sends the browser back to: an address of this tool alone.
    redirect_uri: String,
    /// The places for the codes that are sent.
    lane: Arc<Lane>,
}

/// The digest of the settings of a sign-in: the whole entry, and the issuer, `user_key_claim` and
/// `tenant` of the `[[idps]]` entry behind it. The cookie of a sign-in and the page session both
/// keep it, and end when it is no longer the one in force.
fn settings_digest(entry: &ConnectSignIn, idp: &IdpConfig) -> SettingsDigest {
    let all = json!({
        "entry": entry,
        "issuer": idp.issuer,
        "user_key_claim": idp.user_key_claim.unwrap_or_default().as_str(),
        "tenant": idp.tenant,
    });
    sha256(all.to_string().as_bytes())
}

/// The sign-in entries of a file with the digest of the settings of each. None when its pages are
/// off.
pub(crate) fn settings_of(
    connect: Option<&ConnectSection>,
    idps: &[IdpConfig],
) -> Vec<(String, SettingsDigest)> {
    let entries = connect.filter(|c| c.enabled).into_iter();
    let digest = |s: &ConnectSignIn| {
        let idp = idps.iter().find(|i| i.issuer == s.idp)?;
        Some((s.name.clone(), settings_digest(s, idp)))
    };
    entries
        .flat_map(|c| &c.sign_in)
        .filter_map(digest)
        .collect()
}

/// Tests: the turn at the store for one user, held. See [`Pages::turn_of`].
#[cfg(test)]
pub(crate) struct HeldTurn {
    _turn: tokio::sync::OwnedMutexGuard<()>,
    _of: Arc<deletes::OfUser>,
}

impl Pages {
    /// The pages of `tenant` as `config` has them, or `None` when they are off. For a tenant
    /// other than the default it is called with the tenant's checked files in place and inside
    /// its egress rule. `prefix` is what the tenant's routes start with, and `logins` the
    /// settings of the tools in the same file.
    ///
    /// # Errors
    ///
    /// When a secret or CA file cannot be used, or a client cannot be made.
    pub(crate) fn from_config(
        config: &Config,
        tenant: &TenantId,
        prefix: &str,
        shared: &Arc<Connect>,
        logins: Arc<Settings>,
    ) -> anyhow::Result<Option<Arc<Self>>> {
        let Some(connect) = config.connect.as_ref().filter(|c| c.enabled) else {
            return Ok(None);
        };
        let public = config.server.public_url.as_deref();
        let public =
            public.ok_or_else(|| anyhow::anyhow!("[connect] needs [server] public_url"))?;
        let public = public.trim_end_matches('/');
        let url = reqwest::Url::parse(public)?;
        let place = shared.sessions.place_of(tenant.as_str());
        let mut clients = jwks::EntryClients::new(FETCH_TIMEOUT);
        let whose: Arc<str> = tenant.as_str().into();
        let mut entries = Vec::with_capacity(connect.sign_in.len());
        for s in &connect.sign_in {
            let at = s.at();
            let idp = config.idps.iter().find(|i| i.issuer == s.idp);
            let idp = idp.ok_or_else(|| anyhow::anyhow!("{at}: idp has no [[idps]] entry"))?;
            let secret = Config::sign_in_secret(s)?;
            let (http, _) = clients
                .client(idp.ca_pem_path.as_deref())
                .map_err(|e| anyhow::anyhow!("{at}: {e}"))?;
            let settings = settings_digest(s, idp);
            entries.push(SignIn {
                tenant: whose.clone(),
                name: s.name.clone(),
                issuer: idp.issuer.clone(),
                claim: idp.user_key_claim.unwrap_or_default(),
                idp_tenant: idp.tenant.clone(),
                client_id: s.client_id.clone(),
                settings,
                mark: place.mark_of(&s.name, &settings),
                client: Arc::new(OidcClient::new(
                    Flow::Connect {
                        tenant: whose.clone(),
                    },
                    &signed_in::LOG,
                    Registration {
                        issuer: idp.issuer.clone(),
                        client_id: s.client_id.clone(),
                        redirect_uri: format!("{public}{prefix}/connect/signed-in/{}", s.name),
                        scopes: s.scopes.clone(),
                    },
                    secret,
                    http,
                )),
                verifier: IdpRegistry::load(std::slice::from_ref(idp), "", true)?,
                lane: place.lane_of(&s.name),
            });
        }
        let uses = |provider: &str| -> Vec<String> {
            let of = |u: &&attenuo_proxy::UpstreamConfig| {
                let credential = u.credential.as_ref();
                credential.is_some_and(|c| {
                    c.kind == CredentialKind::UserConnection
                        && c.provider.as_deref() == Some(provider)
                })
            };
            let upstreams = config.upstreams.iter().filter(of);
            upstreams.map(|u| u.name.clone()).collect()
        };
        let mut tools = Vec::new();
        for p in &config.upstream_providers {
            let upstreams = uses(&p.name);
            let Some(settings) = logins.providers.get(&p.name) else {
                continue;
            };
            if upstreams.is_empty() {
                continue;
            }
            let client = ProviderClient::new(p, Config::provider_secret(p)?)
                .map_err(|e| anyhow::anyhow!("{}: {e}", p.at()))?;
            tools.push(Arc::new(Tool {
                provider: p.name.clone(),
                upstreams,
                settings: Arc::clone(settings),
                client,
                redirect_uri: format!("{public}{prefix}/connect/callback/{}", p.name),
                lane: place.lane_to(&p.name),
            }));
        }
        if tenant.is_default() {
            // Its settings are those of the start for as long as the server runs.
            place.connections().put_in_force(&logins);
        }
        Ok(Some(Arc::new(Self {
            shared: Arc::clone(shared),
            place,
            tenant: tenant.as_str().to_owned(),
            start: format!("{}{prefix}", url.path().trim_end_matches('/')),
            address: format!("{public}{prefix}"),
            origin: url.origin().ascii_serialization(),
            entries,
            tools,
            logins,
        })))
    }

    /// The tenant's place among the sessions.
    pub(crate) fn place(&self) -> &Place {
        &self.place
    }

    /// The settings of these pages, for [`Sessions::follow`].
    pub(crate) fn in_force(&self) -> InForce {
        let of = |e: &SignIn| (e.name.clone(), e.settings);
        InForce {
            sign_ins: self.entries.iter().map(of).collect(),
            tools: Arc::clone(&self.logins),
        }
    }

    /// For each request the pages make to a provider, the tenant whose egress rule its client
    /// keeps to.
    pub(crate) fn bound_to(&self) -> Vec<Option<&str>> {
        let keys = self.entries.iter().flat_map(|e| e.verifier.bound_to());
        let codes = self.entries.iter().map(|e| e.client.bound_to());
        let tools = self.tools.iter().map(|t| t.client.bound_to());
        codes.chain(keys).chain(tools).collect()
    }

    /// Tests: the turn at the store of whoever deletes connections of `user`, for as long as what
    /// this returns is there.
    #[cfg(test)]
    pub(crate) async fn turn_of(&self, user: &attenuo_audit::ConnectionUser) -> HeldTurn {
        let of = self.shared.deletes.of(&self.tenant, user);
        HeldTurn {
            _turn: of.turn().await,
            _of: of,
        }
    }

    /// Tests: has the connection `id` of `user` a record of its end, as far as those know who work
    /// on the user's connections now?
    #[cfg(test)]
    pub(crate) fn has_record(&self, user: &attenuo_audit::ConnectionUser, id: &str) -> bool {
        self.shared.deletes.of(&self.tenant, user).has_record(id)
    }

    /// Tests: how many codes could be sent to the tool `provider` at once now.
    #[cfg(test)]
    pub(crate) fn free_codes(&self, provider: &str) -> usize {
        self.lane_to(provider).free().0
    }

    /// Tests: the lane for the codes to the tool `provider`.
    #[cfg(test)]
    pub(crate) fn lane_to(&self, provider: &str) -> Arc<Lane> {
        Arc::clone(&self.tool(provider).unwrap().lane)
    }

    fn tool(&self, provider: &str) -> Option<&Arc<Tool>> {
        self.tools.iter().find(|t| t.provider == provider)
    }

    /// Does an entry of these pages sign the users of `issuer` in?
    fn signs_in(&self, issuer: &str) -> bool {
        self.entries.iter().any(|e| e.issuer == issuer)
    }

    fn entry(&self, name: &str) -> Option<&SignIn> {
        self.entries.iter().find(|e| e.name == name)
    }

    fn sign_in_is_in_force(&self, entry: &str, settings: &SettingsDigest) -> bool {
        self.entry(entry).is_some_and(|e| e.settings == *settings)
    }

    /// Who is signed in with the session the request's cookie names.
    fn who(&self, state: &AppState, headers: &HeaderMap) -> Option<SignedIn> {
        let id = session_id(headers, &self.tenant)?;
        self.shared.sessions.who(
            &self.place,
            term(state),
            state.now().unix_timestamp(),
            &id,
            |entry, settings| self.sign_in_is_in_force(entry, settings),
        )
    }
}

/// The term this node leads in. The gate answers for a node that does not serve, also when that
/// ended while the request ran.
fn term(state: &AppState) -> u64 {
    state.leadership.serving().map_or(0, |(term, _)| term)
}

/// The name of the cookie of a page session.
fn session_cookie(tenant: &str) -> String {
    format!("__Host-attenuo-connect.{tenant}")
}

/// The session id the request's cookie holds.
fn raw_session_id(headers: &HeaderMap, tenant: &str) -> Option<[u8; 32]> {
    cookie_bytes(cookie(headers, &session_cookie(tenant))?)
}

/// What the session of the request's cookie is found by.
fn session_id(headers: &HeaderMap, tenant: &str) -> Option<IdDigest> {
    raw_session_id(headers, tenant).map(|id| sha256(&id))
}

/// The token in the forms of the session `id`. It is made from the id, one way.
fn form_token(id: &[u8; 32]) -> String {
    derived_value(FORM_TOKEN_LABEL, &b64(id))
}

/// The routes of the pages, for the main router. A tenant's go through the routes of the tenants.
/// The two of a sign-in and the callback of a tool take `GET` only. `HEAD` would do what a `GET`
/// does, and use up the sign-in.
pub(crate) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/connect", get(home))
        .route(
            "/connect/sign-in",
            get(sign_in).head(no_head).fallback(only_get),
        )
        .route(
            "/connect/signed-in/{name}",
            get(signed_in).head(no_head).fallback(only_get),
        )
        .route("/connect/to/{provider}", get(consent).post(agreed))
        .route(
            "/connect/callback/{provider}",
            get(callback).head(no_head).fallback(only_get),
        )
        .route("/connect/disconnect/{provider}", post(disconnected))
        .route("/connect/sign-out", post(sign_out))
        .route("/connect/style.css", get(style))
}

/// Whether `path`, as it was sent, is one of the pages of a tenant.
fn is_of_the_pages(path: &str) -> bool {
    let path = match path.strip_prefix("/t/") {
        Some(rest) => rest.find('/').map_or("", |at| &rest[at..]),
        None => path,
    };
    path.strip_prefix("/connect")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The layer around everything the main listener serves, when the pages can be there: every
/// answer to a path of theirs has [`HEADERS`], whoever gives it.
pub(crate) async fn with_headers(req: Request, next: Next) -> Response {
    let ours = is_of_the_pages(req.uri().path());
    let mut answer = next.run(req).await;
    if ours {
        for (name, value) in HEADERS {
            let value = HeaderValue::from_static(value);
            answer.headers_mut().insert(name, value);
        }
    }
    answer
}

/// The answer of a tenant without pages: the path is unknown.
fn no_pages() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

/// The answer to a method that is not served where only `GET` is. As for every other route it is the
/// same for all tenants, and no tenant is looked at.
pub(crate) async fn only_get() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET")]).into_response()
}

/// `HEAD` where only `GET` is served. Without this it would go where a `GET` goes.
async fn no_head(tenant: TenantCtx) -> Response {
    if tenant.connect.is_none() {
        return no_pages();
    }
    only_get().await
}

/// The page of a refusal, with a line in the log.
fn refused(pages: &Pages, refusal: Refusal) -> Response {
    let reason = refusal.code();
    tracing::info!(tenant = %pages.tenant, reason, "a request to the connect pages was refused");
    refusal.answer(&pages.start)
}

fn see(to: &str) -> Response {
    Redirect::to(to).into_response()
}

/// `GET /connect`: the user's tools, or the choice of a sign-in.
async fn home(State(state): State<Arc<AppState>>, tenant: TenantCtx, req: Request) -> Response {
    let Some(pages) = tenant.connect.clone() else {
        return no_pages();
    };
    let headers = req.headers();
    let (Some(who), Some(id)) = (
        pages.who(&state, headers),
        raw_session_id(headers, &pages.tenant),
    ) else {
        let gone = headers
            .contains_key(header::COOKIE)
            .then(|| clear_cookie(&session_cookie(&pages.tenant), "Lax"));
        return with_cookies(pages::choice(&pages, None), gone);
    };
    let user = who.user.clone();
    let of = Arc::clone(&pages);
    let connections = tenant
        .blocking(&state, move |_, t| {
            let store = &t.stores.leases;
            let mut all = HashMap::new();
            for row in store.connections_of_user(&user)? {
                if of.tool(&row.provider).is_some() {
                    // The list has no credential. One that does not open is shown without it.
                    let read = store.connection_by_id(&row.at.id).ok().flatten();
                    all.insert(row.provider, (row.state, read));
                }
            }
            Ok::<_, attenuo_audit::AuditError>(all)
        })
        .await;
    let tools = match connections {
        Ok(connections) => {
            let now = state.now();
            let tools = pages.tools.iter().map(|tool| {
                let (state, account) = match connections.get(&tool.provider) {
                    None => (ToolState::NotConnected, Account::Unknown),
                    Some((ConnectionState::SignInNeeded, _)) => {
                        (ToolState::SignInNeeded, Account::Unknown)
                    }
                    Some((ConnectionState::Connected, row)) => {
                        shown(tool, who.user.issuer(), row.as_ref(), now)
                    }
                };
                (&**tool, state, account)
            });
            Some(tools.collect())
        }
        Err(e) => {
            if let Some(suppressed) = signed_in::LOG.allow(&format!("list\0{}", pages.tenant)) {
                tracing::error!(
                    tenant = %pages.tenant, error = %e, suppressed,
                    "the connections of a user cannot be read for the connect pages"
                );
            }
            None
        }
    };
    pages::tools(&pages, &who, &form_token(&id), tools)
}

/// What the page shows of a connection that holds a login, for a user of `issuer`: whether the
/// login can be used, as a call would find it, and the account.
fn shown(
    tool: &Tool,
    issuer: &str,
    row: Option<&UserConnection>,
    now: time::OffsetDateTime,
) -> (ToolState, Account) {
    let read = row.and_then(|row| {
        let credential = row.credential.as_ref()?;
        let kept = Kept::of(credential)?;
        Some((row.created_at, credential.kind(), kept))
    });
    let Some((signed_in, kind, kept)) = read else {
        return (ToolState::Connected, Account::Unknown);
    };
    let settings = &tool.settings;
    let ends = ends_at(signed_in, settings.max_days, Some(kept.ends_at));
    let may_be_sent = kind == LoginKind::RefreshToken || settings.entry.allow_non_expiring;
    let state = if settings.digest_for(issuer) != Some(kept.settings.as_str()) {
        ToolState::SettingsChanged
    } else if ends <= now || !may_be_sent {
        ToolState::SignInNeeded
    } else {
        ToolState::Connected
    };
    (
        state,
        kept.account.map_or(Account::NotNamed, Account::Named),
    )
}

/// `GET /connect/sign-in`: on to the identity provider.
async fn sign_in(State(state): State<Arc<AppState>>, tenant: TenantCtx, req: Request) -> Response {
    let Some(pages) = tenant.connect.clone() else {
        return no_pages();
    };
    let query = req.uri().query().unwrap_or_default();
    if query.len() > signed_in::MAX_QUERY {
        return refused(&pages, Refusal::BadRequest);
    }
    let one = |name: &str| -> Option<String> {
        let mut all = form_urlencoded::parse(query.as_bytes()).filter(|(n, _)| n == name);
        let value = all.next().map(|(_, v)| v.into_owned());
        value.filter(|_| all.next().is_none())
    };
    let link = match (one("to"), one("e")) {
        (None, None) => None,
        (Some(to), Some(e)) => match Link::of(&to, &e) {
            Some(link) => Some(link),
            None => return refused(&pages, Refusal::BadRequest),
        },
        _ => return refused(&pages, Refusal::BadRequest),
    };
    let Some(entry) = one("with").and_then(|name| pages.entry(&name)) else {
        return refused(&pages, Refusal::NoSuchSignIn);
    };
    let again = one("again").is_some();
    let now = state.now().unix_timestamp();
    let headers = req.headers();
    match signed_in::begin(&pages, entry, headers, now, term(&state), again, link).await {
        Ok(onward) => with_cookies(see(&onward.to), onward.cookies),
        Err(refusal) => refused(&pages, refusal),
    }
}

/// `GET /connect/signed-in/{name}`: back from the identity provider.
async fn signed_in(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Path(mut params): Path<HashMap<String, String>>,
    req: Request,
) -> Response {
    let Some(pages) = tenant.connect.clone() else {
        return no_pages();
    };
    // With a tenant in the path there are more than one.
    let name = params.remove("name").unwrap_or_default();
    let query = req.uri().query().unwrap_or_default();
    // The address of the connection, as the console takes it for its turns, and never a header.
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let browser = signed_in::Browser {
        headers: req.headers(),
        address: &crate::limits::peer_key(peer),
    };
    let (done, clear) = signed_in::finish(&pages, &state, &tenant, &name, query, &browser).await;
    let answer = match done {
        Ok(onward) => with_cookies(see(&onward.to), onward.cookies),
        Err(refusal) => refused(&pages, refusal),
    };
    with_cookies(answer, clear)
}

/// `GET /connect/to/{provider}`: the page on which the user agrees, when the link fits.
async fn consent(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Path(mut params): Path<HashMap<String, String>>,
    req: Request,
) -> Response {
    let Some(pages) = tenant.connect.clone() else {
        return no_pages();
    };
    let provider = params.remove("provider").unwrap_or_default();
    let query = req.uri().query().unwrap_or_default();
    if query.len() > signed_in::MAX_QUERY {
        return refused(&pages, Refusal::BadRequest);
    }
    let mut notes = form_urlencoded::parse(query.as_bytes()).filter(|(n, _)| n == "e");
    // Two notes are none that was made here.
    let e = notes.next().map(|(_, e)| match notes.next() {
        None => e.into_owned(),
        Some(_) => String::new(),
    });
    let headers = req.headers();
    let link = e.as_ref().map(|e| Link::of(&provider, e));
    let (Some(who), Some(id)) = (
        pages.who(&state, headers),
        raw_session_id(headers, &pages.tenant),
    ) else {
        return match link {
            Some(None) => refused(&pages, Refusal::LinkOver),
            link => pages::choice(&pages, link.flatten().as_ref()),
        };
    };
    let Some(tool) = pages.tool(&provider) else {
        return refused(&pages, Refusal::NoSuchTool);
    };
    if let Some(e) = &e {
        let (now, term) = (state.now().unix_timestamp(), term(&state));
        let links = &pages.shared.links;
        match links.check(term, now, &pages.tenant, &provider, e, &who.user) {
            Some(Whose::Theirs) => {}
            Some(Whose::Another) => {
                let user = (who.user.issuer(), who.user.key());
                let records = &pages.shared.records;
                let why = Refused::LinkOfAnother;
                records
                    .refused(&state, &tenant, Some(&provider), user, why)
                    .await;
                return pages::for_someone_else(&pages, &who, link.flatten().as_ref());
            }
            None => return pages::link_over(&pages, &who),
        }
    }
    let from = match e {
        Some(_) => pages::From::Link,
        None => pages::From::Nowhere,
    };
    pages::consent(&pages, tool, &who, &form_token(&id), from)
}

/// `POST /connect/to/{provider}`: the user agreed, so the flow begins.
async fn agreed(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Path(mut params): Path<HashMap<String, String>>,
    req: Request,
) -> Response {
    let Some(pages) = tenant.connect.clone() else {
        return no_pages();
    };
    let provider = params.remove("provider").unwrap_or_default();
    let headers = req.headers().clone();
    let form = match checked_form(&pages, &state, req).await {
        Ok(form) => form,
        Err(refusal) => return refused(&pages, refusal),
    };
    let Some(tool) = pages.tool(&provider) else {
        return refused(&pages, Refusal::NoSuchTool);
    };
    let whose = Who {
        provider,
        issuer: form.who.user.issuer().to_owned(),
        user_key: form.who.user.key().to_owned(),
    };
    let settings = tool.settings.digest_for(&whose.issuer);
    let same = pages
        .place
        .connections()
        .same_digest(&whose, &tool.settings);
    let Some(settings) = settings.filter(|s| same && form.settings.as_deref() == Some(*s)) else {
        // Not what the user has read.
        let changed = pages::From::Changed;
        return pages::consent(&pages, tool, &form.who, &form.token, changed);
    };
    let at = (state.now().unix_timestamp(), term(&state));
    match flow::begin(
        &pages,
        tool,
        &headers,
        at,
        &form.session,
        settings.to_owned(),
    ) {
        Ok((to, cookies)) => with_cookies(pages::onward(&pages, tool, &form.who, &to), cookies),
        Err(refusal) => refused(&pages, refusal),
    }
}

/// `GET /connect/callback/{provider}`: back from the tool.
async fn callback(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Path(mut params): Path<HashMap<String, String>>,
    req: Request,
) -> Response {
    let Some(pages) = tenant.connect.clone() else {
        return no_pages();
    };
    let provider = params.remove("provider").unwrap_or_default();
    let query = req.uri().query().unwrap_or_default();
    flow::finish(&pages, &state, &tenant, &provider, query, req.headers()).await
}

/// `POST /connect/disconnect/{provider}`: end the user's connection at the tool.
async fn disconnected(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Path(mut params): Path<HashMap<String, String>>,
    req: Request,
) -> Response {
    let Some(pages) = tenant.connect.clone() else {
        return no_pages();
    };
    let provider = params.remove("provider").unwrap_or_default();
    let form = match checked_form(&pages, &state, req).await {
        Ok(form) => form,
        Err(refusal) => return refused(&pages, refusal),
    };
    let Some(tool) = pages.tool(&provider).cloned() else {
        return refused(&pages, Refusal::NoSuchTool);
    };
    disconnect::disconnect(&pages, &state, &tenant, tool, form.who.user).await
}

/// `POST /connect/sign-out`: end the session.
async fn sign_out(State(state): State<Arc<AppState>>, tenant: TenantCtx, req: Request) -> Response {
    let Some(pages) = tenant.connect.clone() else {
        return no_pages();
    };
    let form = match checked_form(&pages, &state, req).await {
        Ok(form) => form,
        Err(refusal) => return refused(&pages, refusal),
    };
    pages.shared.sessions.end(&pages.place, &form.session);
    let gone = clear_cookie(&session_cookie(&pages.tenant), "Lax");
    with_cookies(see(&format!("{}/connect", pages.start)), [gone])
}

/// `GET /connect/style.css`.
async fn style(tenant: TenantCtx) -> Response {
    if tenant.connect.is_none() {
        return no_pages();
    }
    let css = HeaderValue::from_static("text/css; charset=utf-8");
    ([(header::CONTENT_TYPE, css)], pages::STYLE).into_response()
}

/// A form of these pages, sent by the user of a live session.
struct Form {
    /// What the session is found by.
    session: IdDigest,
    /// Whose it is.
    who: SignedIn,
    /// The token in the forms of the session.
    token: String,
    /// The field [`FORM_SETTINGS`], when it is there once.
    settings: Option<String>,
}

/// The rules of every `POST` (see the module). The headers are looked at before the body is read.
async fn checked_form(pages: &Pages, state: &AppState, req: Request) -> Result<Form, Refusal> {
    let (parts, body) = req.into_parts();
    let headers = &parts.headers;
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let origin = origins.next().filter(|_| origins.next().is_none());
    if origin.is_none_or(|o| o.as_bytes() != pages.origin.as_bytes()) {
        return Err(Refusal::OtherOrigin);
    }
    let mut sites = headers.get_all(SEC_FETCH_SITE).iter();
    if sites.any(|site| site.as_bytes() != b"same-origin") {
        return Err(Refusal::OtherOrigin);
    }
    let kind = headers.get(header::CONTENT_TYPE);
    let kind = kind.and_then(|v| v.to_str().ok()).unwrap_or_default();
    let kind = kind.split(';').next().unwrap_or_default().trim();
    if !kind.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        return Err(Refusal::NotAForm);
    }
    let body = axum::body::to_bytes(body, MAX_FORM).await;
    let body = body.map_err(|e| match crate::limits::is_body_timeout(&e) {
        true => Refusal::FormTooSlow,
        false => Refusal::FormTooLarge,
    })?;
    let id = raw_session_id(headers, &pages.tenant).ok_or(Refusal::SessionOver)?;
    let who = pages.who(state, headers).ok_or(Refusal::SessionOver)?;
    let one = |field: &str| {
        let mut all = form_urlencoded::parse(&body).filter(|(name, _)| name == field);
        let value = all.next().map(|(_, value)| value.into_owned());
        value.filter(|_| all.next().is_none())
    };
    let expected = form_token(&id);
    if !one(FORM_TOKEN).is_some_and(|t| constant_time_eq(t.as_bytes(), expected.as_bytes())) {
        return Err(Refusal::WrongFormToken);
    }
    Ok(Form {
        session: sha256(&id),
        who,
        token: expected,
        settings: one(FORM_SETTINGS),
    })
}
