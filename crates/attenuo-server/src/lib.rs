//! `attenuo-server`: wires the token issuer, policy engine, audit log, lease registry and MCP
//! proxy into one HTTP service.
//!
//! The crate holds no authorization logic of its own beyond composing the others
//! ([ADR-0004](../../docs/decisions/0004-rust-workspace-layout.md)); the one place a call is
//! decided is [`authz::Pipeline::decide`]. See `docs/design/server.md` for the request flow.
//!
//! | Route | Auth | Purpose |
//! |---|---|---|
//! | `POST /token` | client credentials + IdP credential | hop 0 from an OIDC ID token or ID-JAG (`idp`) |
//! | `POST /token` | subject token in body; actor by client credentials or `actor_token` (`actor`) | RFC 8693 exchange, hop n to n+1 |
//! | `POST /token/renew` | delegation token (bearer; with a `DPoP` proof when bound, [`dpop`]) | extend the last hop's lease |
//! | `POST /access/v1/evaluation` | delegation token (bearer); or `[[peps]]` credentials with `[authzen] allow_unsigned_chain` | AuthZEN evaluation |
//! | `POST /access/v1/evaluations` | same as above | AuthZEN batch evaluation, at most `[authzen] max_batch` entries |
//! | `POST /access/v1/search/action` | same as above | AuthZEN action search: the catalog tools of one server the pipeline would allow, at most `[authzen] max_batch` evaluated per page; one `search` audit record, no charge or approval |
//! | `GET /.well-known/authzen-configuration` | none | AuthZEN metadata |
//! | `GET /.well-known/jwks.json` | none | public keys of the tokens |
//! | `GET /.well-known/attenuo-key-certificates.json` | none | certificates of delegated token keys |
//! | `GET /.well-known/attenuo-audit-keys.json` | none | public keys that verify the audit log |
//! | `GET /.well-known/oauth-protected-resource`, `GET /.well-known/oauth-protected-resource/mcp/{server}` | none | RFC 9728 Protected Resource Metadata of the base URL and of each MCP upstream, with `[oauth_discovery]` on ([`discovery`]) |
//! | `GET /.well-known/oauth-authorization-server` | none | RFC 8414 metadata of the issuer and its token endpoint, with `[oauth_discovery]` on |
//! | `GET /healthz` | none | liveness |
//! | `GET /metrics` | none | Prometheus metrics, on `[metrics] listen` only (separate port) |
//! | `GET /readyz` | none | readiness: audit store and lease store answer; `[audit.sink]` health ([`sink`]); `[[audit.export]]` state, which never fails readiness ([`audit_export`]) |
//! | `GET /leaderz` | none | 200 while this node leads and serves, 503 otherwise (always 200 on SQLite, the only node); load balancers route on it ([`cluster`]) |
//! | `POST/GET/DELETE /mcp/{server}` | delegation token | MCP proxy |
//! | `POST/GET/DELETE /ext-authz/v1/mcp/{server}` | gateway secret, then the delegation token it forwards | the proxy's decision for a gateway's `extAuthz` check, mounted only with an `[[ext_authz]]` entry |
//! | `POST /admin/root-token` | admin | dev-only hop-0 mint ([`routes::dev_root`]), mounted only with `[dev] allow_root_mint = true` |
//! | `POST /admin/leases/{id}/revoke`, `GET /admin/leases/{id}` | admin | leases |
//! | `POST /admin/leases/revoke?preview` | admin | revoke every lease of one user, one chain, or the chains that opened one MCP session (`session`), with the cascade, audited ([`routes::admin::revoke_by_selector`]) |
//! | `GET /admin/leases/{id}/tree?max_nodes` | admin | lease subtree, ancestors and how many leases a revoke would change (read-only, [`routes::admin::lease_tree`]) |
//! | `POST /admin/budgets/refund` | admin | return what one decision charged to the run limits, once, audited ([`routes::admin::refund_budget`]) |
//! | `POST /admin/connections/delete` | admin | delete every connection of one user to the tools behind attenuo, and end the user's sessions on the connect pages, audited; 404 without `[connect]`, which no released path accepts yet (`connect::deletion`) |
//! | `GET /admin/audit`, `/admin/audit/verify`, `/admin/audit/checkpoint` | admin | audit |
//! | `GET /admin/audit/entries/{seq}`, `/admin/audit/records/{id}`, `/admin/audit/checkpoints` | admin | one entry with its context; stored checkpoints (read-only) |
//! | `GET /admin/audit/export?from&to` | admin | stream a verifiable slice of the log as JSON Lines |
//! | `GET /admin/audit/export/sinks` | admin | each `[[audit.export]]` sink's cursor, lag and state, and the cursor rows of sinks no longer configured ([`audit_export`]) |
//! | `GET /admin/audit/prune/plan?through` or `?before`, `POST /admin/audit/prune` | admin | plan and commit a prune of the oldest entries behind a signed anchor, with `[audit.retention] prune = "manual"` or `"auto"` ([`routes::retention`]; the automatic prune is [`auto_prune`]) |
//! | `GET /admin/audit/anchors` | admin | the signed anchors of past prunes, newest first (read-only) |
//! | `GET /admin/encryption/keys` | admin | the tenant's encryption keys, each wrapped under its KEK, as one bundle for an offline verify, audited before it is given ([`routes::encryption_keys`]) |
//! | `POST /admin/encryption/rewrap` | admin | wrap the tenant's encryption keys again with the newest version of its KEK, in parts ([`mod@routes::rewrap`]) |
//! | `POST /admin/policies/reload` | admin | hot-reload the Cedar policy file |
//! | `POST /admin/operators/reload` | admin | re-read `[[admin.operators]]` from the config file and swap them in ([`routes::admin::reload_operators`]) |
//! | `POST /admin/agents/reload` | admin | re-read `[[agents]]` and `[[peps]]` from the config file, check them as startup does and swap both in at once; tokens already issued are not revoked ([`routes::admin::reload_agents`]) |
//! | `POST /admin/keys/reload` | admin | re-read the `[issuer]` key files named in the config file and swap in the new signing key and verifying keys at once; refuses to drop the current key or a key that signed the audit log unless asked ([`routes::keys::reload_keys`]) |
//! | `POST /admin/tls/reload` | admin | re-read the `[server.tls]`, `[admin_ui.tls]` and `[admin_ui.scim.tls]` certificate and key files (the paths read at startup) and put them in force for new connections, all or none; open connections keep the old ones; refuses files that startup would refuse, and an expired or not yet valid certificate ([`routes::tls_reload::reload_tls`]) |
//! | `GET /admin/cluster` | admin (role `admin`) | this node's role, the digests of its files and of what it enforces, the lease, the clock gap, the digests in force, each node's report and the stored key ceilings; read-only, served on a standby too, not on the console listener ([`cluster_status::cluster_status`]) |
//! | `GET /admin/console/accounts` | admin (role `admin`) | the console accounts of the identity provider, deleted ones too, with their groups and the digest that finds each person's records; 404 without `[admin_ui.scim]` (`scim::admin`) |
//! | `GET /admin/console/groups` | admin (role `admin`) | the groups of those accounts, with the number of members, the mark `incomplete` and the digest that finds each group's records; 404 without `[admin_ui.scim]` (`scim::admin`) |
//! | `GET /admin/policies` | admin | the policy set in force: ids, text, file digest, load time ([`routes::policies`]) |
//! | `GET /admin/policies/check` | admin | lint the policy file on disk against the running schema; swaps nothing |
//! | `POST /admin/policies/evaluate` | admin | dry run: what the loaded policies say about one call, optionally with a stated run-limit state (`budget`); no lease check, no charge, no audit |
//! | `POST /approvals/{id}` | the originating user's IdP ID token (never a delegation token) | grant or decline a pending approval ([`routes::approvals`]) |
//! | `GET /approvals/{id}` | the user's ID token, or a delegation token of the same run | the approval: exact call, labels, state, expiry |
//! | `GET /admin/approvals?chain_id`, `GET /admin/approvals/{id}`, `POST /admin/approvals/{id}` | admin | list, show, and grant or decline as an operator |
//! | `GET /admin/whoami` | admin | the name, role and expiry of the credential that sent the request ([`routes::admin::whoami`]) |
//!
//! "admin" in the Auth column means an admin credential (`[admin] token` or an
//! `[[admin.operators]]` entry, [`operators`]) whose role is at least the one
//! [`operators::ROUTE_ROLES`] lists for the route: `viewer` for reads, `operator` for revoking
//! leases and deciding approvals, `admin` for the rest. A role too low is 403
//! `admin_role_insufficient`.
//!
//! **Console listener.** With `[admin_ui] enabled = true` a second listener on
//! `[admin_ui] listen` (default `127.0.0.1:9101`) serves the embedded console under
//! `/admin/ui/` and the admin routes above that have no side effect, behind the same admin
//! bearer; revoke, reload and budget refunds only with `[admin_ui] allow_write = true`, and never
//! `/admin/root-token`. Every response there carries a strict CSP and the other headers in
//! [`admin_ui::SECURITY_HEADERS`], and no CORS headers. See [`admin_ui`].
//!
//! **Admin listener.** With `[admin] listen` set, every `/admin/*` route above is served on
//! that address only ([`admin_router`]), behind the same admin bearer, and the main listener
//! answers those paths as it answers any unknown path. Without it they are on the main
//! listener, which the server accepts, when `[server] listen` or the host of `[server]
//! public_url` is not loopback, only with `[admin] serve_on_main_listener = true` (S-1).
//! `/healthz`, `/readyz` and everything else stay on the main listener.
//!
//! **Identity provider's listener.** With `[admin_ui.scim]` a listener of its own on
//! `[admin_ui.scim] listen` serves `/scim/v2/*` to the console's identity provider, behind the
//! provider's own bearer token (the `scim` module, ADR-0045). It serves nothing else, and no other
//! listener serves those paths. Experimental.
//!
//! **Forwarding listener.** With `[server.forwarded_client_cert]` a listener of its own serves
//! the main router to the reverse proxies in `trusted_peers`, which forward the client's TLS
//! certificate in the RFC 9440 `Client-Cert` headers (the `forwarded` module). The `/admin/*` routes
//! answer there as unknown paths. Every other listener refuses those headers with 400.

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![warn(unreachable_pub)]
#![warn(clippy::missing_errors_doc)]
#![warn(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]

// The integration tests' fakes name the crate so, and the crate's own tests use them too.
#[cfg(test)]
extern crate self as attenuo_server;

pub(crate) mod actor;
// Used by the integration tests.
pub mod admin_ui;
pub(crate) mod approval_tokens;
pub mod audit_export;
// Used by the integration tests.
pub mod auto_prune;
// Used by the benches (`result_digest`).
pub mod authz;
pub(crate) mod cert_binding;
pub(crate) mod client_cert;
pub(crate) mod client_cert_verifier;
pub(crate) mod client_crl;
pub(crate) mod client_pki;
pub(crate) mod client_spiffe;
pub(crate) mod client_spiffe_endpoint;
pub(crate) mod client_x5c;
pub(crate) mod clientauth;
// The shared parts of the cloud signers (ADR-0041): SigV4 signs the S3 sink's requests; the
// credential provider and its HTTP client are not reachable from a running server yet.
pub mod cloud;
// Used by the integration tests (the route lists, a manual leadership).
pub mod cluster;
pub mod cluster_status;
pub mod config;
mod connect;
pub mod console_oidc;
pub mod console_scim;
pub(crate) mod cpu_turn;
mod delegated_keys;
#[cfg(test)]
pub(crate) mod delivery_proxy_tests;
// Used by the fuzz targets.
pub mod dpop;
// Used by the integration tests (the paths).
pub mod discovery;
pub(crate) mod early_close;
pub(crate) mod failed_auth;
// The key ring of customer-held keys (ADR-0040, plan PR 4); not reachable from a running
// server until plan PR 7.
pub mod encryption;
// Used by the integration tests.
pub mod error;
pub(crate) mod external_signer;
pub(crate) mod forwarded;
pub(crate) mod idp;
/// The cells that hold what a node enforces from memory, written only after the term check.
pub mod in_force;
pub mod issuer_keys;
mod issuer_load;
mod join_settings;
pub mod key_change;
pub(crate) mod limits;
pub(crate) mod listen;
// Used by `main` and the integration tests.
pub mod logging;
// Used by the integration tests.
pub mod metrics;
// Used by the integration tests.
pub mod notify;
pub(crate) mod oidc_client;
pub(crate) mod opened;
// Used by the integration tests.
pub mod operators;
pub(crate) mod place;
pub mod pod_label;
#[cfg(test)]
pub(crate) mod read_limits_tests;
pub(crate) mod refused_keys;
pub(crate) mod reload_reads;
pub(crate) mod replay;
pub(crate) mod resources;
mod restored;
#[cfg(test)]
#[allow(unsafe_code)]
pub(crate) mod test_memory;
// Every test of this crate that captures log lines needs it, whatever other tests run beside it.
#[cfg(test)]
#[allow(dead_code, unreachable_pub, unsafe_code)]
#[path = "../../attenuo-audit/tests/common/two_dispatchers.rs"]
mod two_dispatchers;
#[cfg(test)]
pub(crate) mod vault_for_tests;
// The rollback checks on Postgres (plan PR 8); used by the integration tests.
#[cfg(feature = "postgres")]
pub mod rollback;
// Used by the integration tests.
pub mod routes;
// The places for long answers and for long request bodies (ADR-0014).
pub(crate) mod answer_rooms;
pub(crate) mod body_rooms;
// Each tenant's share of `[proxy] max_sessions` (ADR-0039 section 8).
pub(crate) mod session_shares;
// The listener that the console's identity provider calls (ADR-0045).
pub(crate) mod scim;
// Used by the two sources of users' tokens.
pub(crate) mod searched_tokens;
// Used by the integration tests.
pub mod sink;
pub(crate) mod state;
// The tenant state and the `TenantCtx` extractor (ADR-0039, PR 1 of the multi-tenancy plan).
pub mod takeover;
pub mod telemetry;
pub mod tenant;
// The tenant registry from files (ADR-0039, PR 6 of the multi-tenancy plan).
pub mod tenancy;
pub(crate) mod tls;
pub(crate) mod token_endpoint;
// Used by the integration tests.
pub mod upstream_credentials;
// The client of a tool at which users sign in (ADR-0046 section 8); not reachable from a running
// server yet.
pub mod upstream_provider;
// Used by the two sources of users' tokens.
pub(crate) mod unanswered;
// The logins that users left at the tools, and the access tokens got with them (ADR-0046 section
// 8); not reachable from a running server yet.
#[allow(dead_code)]
pub(crate) mod user_connection;
pub mod user_exchange;

/// Thin wrappers over crate-private code for the cargo-fuzz targets (`fuzz/`): the
/// `[idps.id_jag_ceiling]` code for `idjag_ceiling`, the DER reads of the TLS client
/// certificate check (`client_pki`) for `client_pki_der`, the CRL file reads (`client_crl`)
/// for `client_crl_der`, the RFC 9440 header reads (`forwarded`) for
/// `forwarded_client_cert`, the `x5c` reads of a client's JWK Set (`client_x5c`) for
/// `client_x5c`, the SPIFFE bundle reads (`client_spiffe`) for `client_spiffe_bundle`, and the
/// bodies and filters of the identity provider's listener (`scim`) for `scim_body`.
/// **Not a public API**: behind the
/// `fuzzing` feature, which only `fuzz/Cargo.toml` enables, hidden from the docs, and free to
/// change or go with any release.
/// Each wrapper calls the server's own function; none holds logic of its own.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    use std::sync::Arc;

    use attenuo_core::CapabilitySet;
    use serde_json::{Map, Value};

    use crate::config::IdJagCeilingConfig;
    use crate::error::ApiError;
    use crate::idp::ceiling;

    /// A checked `[idps.id_jag_ceiling]` (`idp::ceiling::IdJagCeiling`).
    #[derive(Debug, Clone)]
    pub struct IdJagCeiling(ceiling::IdJagCeiling);

    /// `idp::ceiling::Applied`: the ceiling for one ID-JAG.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Applied {
        /// The ceiling's capabilities.
        pub capabilities: CapabilitySet,
        /// The claims that were present and narrowed it, in the order applied.
        pub claims: Vec<&'static str>,
        /// The steps before the last that hold a capability with limits.
        pub limited_steps: Vec<CapabilitySet>,
        /// What each claim whose capabilities hold limits named.
        pub limited_claims: Vec<CapabilitySet>,
    }

    impl IdJagCeiling {
        /// `IdJagCeiling::from_config`, as the server checks the table at start.
        ///
        /// # Errors
        ///
        /// The message the server refuses to start with.
        pub fn from_config(cfg: &IdJagCeilingConfig) -> Result<Self, String> {
            ceiling::IdJagCeiling::from_config(cfg).map(Self)
        }

        /// `IdJagCeiling::apply`: the ceiling an ID-JAG with these `claims` leaves of `grant`.
        pub fn apply(&self, grant: &CapabilitySet, claims: &Map<String, Value>) -> Applied {
            let a = self.0.apply(grant, claims);
            Applied {
                capabilities: a.capabilities,
                claims: a.claims,
                limited_steps: a.limited_steps,
                limited_claims: a.limited_claims,
            }
        }
    }

    /// Hop-0 narrowing of `requested` against the root grant `granted` and, when given, the
    /// ceiling and the ID-JAG's `claims`: `idp::intake::narrow` once the ceiling is looked up.
    ///
    /// # Errors
    ///
    /// The `400 invalid_scope` the intake answers with.
    pub fn narrow(
        granted: &CapabilitySet,
        ceiling: Option<&IdJagCeiling>,
        claims: &Map<String, Value>,
        requested: &CapabilitySet,
    ) -> Result<CapabilitySet, ApiError> {
        crate::idp::intake::narrow_with(
            ceiling.map(|c| &c.0),
            "https://idp.fuzz",
            "agent:fuzz",
            claims,
            granted,
            requested,
        )
        .map(|n| n.capabilities)
    }

    /// `client_pki::is_ca`: whether a certificate's `basicConstraints` says `CA:TRUE`, in DER.
    pub fn pki_is_ca(cert: &[u8]) -> bool {
        crate::client_pki::is_ca(cert)
    }

    /// `client_pki::uri_name_count`: the URI names of a certificate's `subjectAltName`.
    pub fn pki_uri_name_count(cert: &[u8]) -> Option<usize> {
        crate::client_pki::uri_name_count(cert)
    }

    /// The contents of a certificate's issuer and subject names (`client_pki::tbs`).
    pub fn pki_issuer_subject(cert: &[u8]) -> Option<(&[u8], &[u8])> {
        crate::client_pki::tbs(cert).map(|t| (t.issuer, t.subject))
    }

    /// `client_pki::not_after`: a certificate's `notAfter`, in Unix seconds.
    pub fn pki_not_after(cert: &[u8]) -> Option<i64> {
        crate::client_pki::not_after(cert)
    }

    /// `forwarded::parse_values`: the DER of the leaf and of the chain from the
    /// `Client-Cert` and `Client-Cert-Chain` values (`None`: absent), or why they are refused.
    #[allow(clippy::type_complexity)]
    pub fn forwarded_parse_values(
        leaf: Option<&[u8]>,
        chain: Option<&[u8]>,
    ) -> Result<Option<(Vec<u8>, Vec<Vec<u8>>)>, &'static str> {
        crate::forwarded::parse_values(leaf, chain)
    }

    /// `forwarded::parse` over a header map holding these lines: whether a certificate was
    /// taken (`Ok(true)`), the headers were absent (`Ok(false)`), or why they are refused.
    pub fn forwarded_parse_headers(lines: &[(bool, &[u8])]) -> Result<bool, &'static str> {
        let mut headers = axum::http::HeaderMap::new();
        for (chain, value) in lines {
            let Ok(value) = axum::http::HeaderValue::from_bytes(value) else {
                continue;
            };
            let name = if *chain {
                crate::forwarded::CLIENT_CERT_CHAIN
            } else {
                crate::forwarded::CLIENT_CERT
            };
            headers.append(name, value);
        }
        crate::forwarded::parse(&headers, &crate::client_pki::SharedStates::new())
            .map(|c| c.is_some())
    }

    /// Which call to `/scim/v2/Users` or `/scim/v2/Groups` a body belongs to
    /// (`scim::read::Kind`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ScimCall {
        /// `POST`.
        Create,
        /// `PUT`.
        Replace,
        /// `PATCH`.
        Patch,
    }

    /// What `scim::read::read` makes of a body, and what the store then gets of it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ScimBody {
        /// `externalId`, when the body has one that can be read.
        pub external_id: Option<String>,
        /// `userName`, when the body has one that can be read.
        pub user_name: Option<String>,
        /// Every value of `active` that can be read.
        pub active: Vec<bool>,
        /// Whether something in the body is refused.
        pub refused: bool,
        /// `NewAccount::active`, if the body makes an account.
        pub new_active: bool,
        /// `AccountUpdate::active`, if the body changes one.
        pub update_active: Vec<bool>,
    }

    fn scim_kind(call: ScimCall) -> crate::scim::read::Kind {
        use crate::scim::read::Kind;
        match call {
            ScimCall::Create => Kind::Create,
            ScimCall::Replace => Kind::Replace,
            ScimCall::Patch => Kind::Patch,
        }
    }

    /// `scim::read::read`.
    pub fn scim_body(call: ScimCall, body: &[u8]) -> ScimBody {
        use crate::scim::read::{read, Kind};
        let kind = scim_kind(call);
        let read = read(kind, body);
        let update = read.to_update(kind == Kind::Patch);
        ScimBody {
            new_active: read.to_new().active,
            update_active: update.active,
            refused: update.refused,
            external_id: read.external_id,
            user_name: read.user_name,
            active: read.active,
        }
    }

    /// `scim::alike::assert_alike`: panics when the reader of these bodies and `serde_json` do not
    /// read `body` alike.
    pub fn scim_json_is_read_alike(body: &[u8]) {
        crate::scim::alike::assert_alike(body);
    }

    /// `scim::group_read::read` with the caps as they are without a setting: what the store gets of
    /// the body as a change of a group, and whether the call can take someone out of it.
    pub fn scim_group_body(call: ScimCall, body: &[u8]) -> (attenuo_audit::GroupChange, bool) {
        let read = crate::scim::group_read::read(scim_kind(call), body, 25_000);
        let takes_away = read.takes_away();
        (read.into_change(call == ScimCall::Patch), takes_away)
    }

    /// `scim::filter::read_group`, as [`scim_filter`].
    pub fn scim_group_filter(text: &str) -> Option<(&'static str, String)> {
        use crate::scim::filter::{read_group, GroupFilter};
        read_group(text).map(|filter| match filter {
            GroupFilter::DisplayName(name) => ("displayName", name),
            GroupFilter::ExternalId(id) => ("externalId", id),
        })
    }

    /// `scim::filter::read`: the attribute and the value of a filter that is served.
    pub fn scim_filter(text: &str) -> Option<(&'static str, String)> {
        use crate::scim::filter::{read, Filter};
        read(text).map(|filter| match filter {
            Filter::UserName(name) => ("userName", name),
            Filter::ExternalId(id) => ("externalId", id),
        })
    }

    /// `clientauth::parse_client_jwks` with `tls_client_cert_from_jwks` (and so
    /// `client_x5c::parse` on each key): the SHA-256 of the certificate each key's `x5c`
    /// registers (`None`: no `x5c`), or the refusal.
    pub fn x5c_jwks(text: &str) -> Result<Vec<Option<[u8; 32]>>, String> {
        crate::clientauth::x5c_of_jwks(text, true)
    }

    /// `clientauth::parse_client_jwks` without the setting: no key's `x5c` is read.
    pub fn x5c_jwks_off(text: &str) -> Result<Vec<Option<[u8; 32]>>, String> {
        crate::clientauth::x5c_of_jwks(text, false)
    }

    /// `client_x5c::spki_is_jwk`, with the JWK given as JSON text (`None`: not a JWK).
    pub fn x5c_spki_is_jwk(spki: &[u8], jwk: &str) -> Option<bool> {
        let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_str(jwk).ok()?;
        Some(crate::client_x5c::spki_is_jwk(spki, &jwk))
    }

    /// What a fetched SPIFFE bundle document goes through before it is put in force:
    /// `client_spiffe::parse`, the roots as trust anchors (`client_spiffe::Roots::new`), and
    /// at least one root within its dates by the wall clock.
    /// The SHA-256 of each root in the order kept, `client_spiffe::roots_sha256` of them,
    /// `spiffe_sequence` and `spiffe_refresh_hint`; or the refusal. A text that is not JSON is
    /// refused as the fetch refuses it.
    #[allow(clippy::type_complexity)]
    pub fn spiffe_bundle(
        text: &str,
    ) -> Result<(Vec<[u8; 32]>, String, Option<u64>, Option<u64>), String> {
        use sha2::Digest as _;
        let doc: serde_json::Value =
            serde_json::from_str(text).map_err(|_| "not JSON".to_owned())?;
        let parsed = crate::client_spiffe::parse(&doc)?;
        let roots = crate::client_spiffe::Roots::new(parsed.roots.clone())?;
        // As the fetch: a bundle with no root within its dates now is refused.
        if roots.in_date_count(time::OffsetDateTime::now_utc().unix_timestamp()) == 0 {
            return Err("every x509-svid certificate of the bundle is outside its dates".into());
        }
        let shas = parsed
            .roots
            .iter()
            .map(|c| sha2::Sha256::digest(c.as_ref()).into())
            .collect();
        Ok((
            shas,
            crate::client_spiffe::roots_sha256(&parsed.roots),
            parsed.sequence,
            parsed.refresh_hint,
        ))
    }

    /// What `client_crl::parse` reads from a CRL file's bytes (PEM or DER), up to its
    /// signature: (issuer name contents, `thisUpdate`, `nextUpdate`, `cRLNumber` without
    /// leading zero bytes, the number of listed certificates), or why it is refused.
    #[allow(clippy::type_complexity)]
    pub fn crl_parse(bytes: &[u8]) -> Result<(Vec<u8>, i64, i64, Option<Vec<u8>>, usize), String> {
        crate::client_crl::parse(std::path::Path::new("fuzz.crl"), bytes).map(|(c, _)| c.summary())
    }

    /// `client_crl::facts`: (issuer name contents, `thisUpdate`, `nextUpdate`, `cRLNumber`
    /// contents, whether there is an `issuingDistributionPoint`).
    #[allow(clippy::type_complexity)]
    pub fn crl_facts(der: &[u8]) -> Option<(&[u8], i64, i64, Option<&[u8]>, bool)> {
        crate::client_crl::facts(der).map(|f| {
            (
                f.issuer,
                f.this_update,
                f.next_update,
                f.number,
                f.distribution_point,
            )
        })
    }

    /// `client_crl::signed_data`: the to-be-signed element, the signature algorithm contents
    /// and the signature of a signed X.509 object.
    pub fn crl_signed_data(der: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
        crate::client_crl::signed_data(der).map(|s| (s.tbs, s.alg, s.signature))
    }

    /// `client_crl::may_sign_crls`: whether a certificate's `keyUsage`, if any, allows
    /// `cRLSign`.
    pub fn crl_may_sign(cert: &[u8]) -> bool {
        crate::client_crl::may_sign_crls(cert)
    }

    /// `client_crl::verify_signature` of the signed object `der` (certificate or CRL) with
    /// the key whose `subjectPublicKeyInfo` contents are `spki`; false when `der` does not
    /// split into its signed parts.
    pub fn crl_verify_signature(spki: &[u8], der: &[u8]) -> bool {
        crate::client_crl::signed_data(der)
            .is_some_and(|s| crate::client_crl::verify_signature(spki, &s))
    }

    /// An entry's CA file, issuer file and CRL files, as their bytes, for [`crl_check`].
    #[derive(Debug, Clone, Copy)]
    pub struct CrlEntry<'a> {
        /// `tls_client_ca_pem_path`'s bytes.
        pub ca_pem: &'a [u8],
        /// `tls_client_crl_issuer_pem_path`'s bytes, when set.
        pub issuer_pem: Option<&'a [u8]>,
        /// The bytes of each file of `tls_client_crl_paths`.
        pub crls: &'a [Vec<u8>],
        /// `tls_client_crl_stale = "refuse"`.
        pub stale_refuse: bool,
        /// `tls_client_crl_missing = "refuse"`.
        pub missing_refuse: bool,
        /// The server clock, in Unix seconds.
        pub now: i64,
    }

    /// What [`crl_check`] answers: the reason (`not_refused`, `crl_missing`, `crl_stale`,
    /// `crl_ignored`, `certificate_revoked`) of each query, of each trust anchor of the CA
    /// file in order, and the outcome of the whole check of the client certificate chain.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CrlAnswers {
        /// `CrlSet::status` of each query.
        pub statuses: Vec<&'static str>,
        /// `CrlSet::anchor_status` of each trust anchor.
        pub anchors: Vec<&'static str>,
        /// `client_pki::verify` of the chain (`path_status` on each path rustls-webpki
        /// builds), or why it was refused.
        pub verify: Result<(), &'static str>,
    }

    /// `client_crl::load` of `entry` (`signers`, the signature, date and issuer-file checks,
    /// the trust anchors' issuers), then `CrlSet::status` of each (issuer name contents,
    /// `subjectPublicKeyInfo` contents, serial number) of `queries`, `CrlSet::anchor_status`
    /// of each anchor, and `client_pki::verify` of `chain` (leaf first) for an entry whose
    /// `tls_client_auth_san_uri` is `name`. `Err` when the files are refused, as at a start.
    pub fn crl_check(
        entry: &CrlEntry<'_>,
        queries: &[(&[u8], &[u8], &[u8])],
        chain: &[Vec<u8>],
        name: &str,
    ) -> Result<CrlAnswers, String> {
        use crate::client_crl::{Loading, Settings};
        use crate::config::ClientCrlRule;
        use std::path::{Path, PathBuf};
        let now =
            time::OffsetDateTime::from_unix_timestamp(entry.now).map_err(|e| e.to_string())?;
        let rule = |refuse| {
            if refuse {
                ClientCrlRule::Refuse
            } else {
                ClientCrlRule::Allow
            }
        };
        let ca = crate::client_pki::ca_file(entry.ca_pem)?;
        let mut loading = Loading::new(now);
        let issuers = Path::new("fuzz-issuers.pem");
        if let Some(pem) = entry.issuer_pem {
            loading.add_issuer_file(issuers, crate::client_pki::ca_file(pem)?);
        }
        let paths: Vec<PathBuf> = (0..entry.crls.len())
            .map(|i| PathBuf::from(format!("fuzz-{i}.crl")))
            .collect();
        for (path, bytes) in paths.iter().zip(entry.crls) {
            loading.add(path, bytes)?;
        }
        let settings = Settings {
            paths: &paths,
            issuers: entry.issuer_pem.map(|_| issuers),
            stale: Some(rule(entry.stale_refuse)),
            missing: Some(rule(entry.missing_refuse)),
        };
        let set = crate::client_crl::load(&settings, &ca, &mut loading)?;
        let statuses = queries
            .iter()
            .map(|(issuer, spki, serial)| set.status(issuer, spki, serial, entry.now).reason())
            .collect();
        let anchors = ca
            .anchors()
            .map(|(a, _)| {
                set.anchor_status(
                    a.subject.as_ref(),
                    a.subject_public_key_info.as_ref(),
                    entry.now,
                )
                .reason()
            })
            .collect();
        let pki = crate::client_pki::Pki {
            ca_path: "fuzz-ca.pem".into(),
            ca: Arc::new(ca),
            name: crate::client_pki::san_uri(name)?,
            crls: Some(Arc::new(set)),
        };
        let ders: Vec<rustls::pki_types::CertificateDer<'_>> = chain
            .iter()
            .map(|c| rustls::pki_types::CertificateDer::from(c.as_slice()))
            .collect();
        let verify = match crate::client_cert::ClientCertificate::from_handshake(&ders) {
            None => Err("no_certificate"),
            Some(cert) => crate::client_pki::verify(&pki, &cert, now).map_err(|r| r.reason),
        };
        Ok(CrlAnswers {
            statuses,
            anchors,
            verify,
        })
    }

    /// `client_pki::useful_intermediates`: the intermediates of `sent` kept for path building
    /// for the client certificate `leaf`.
    pub fn pki_useful_intermediates(leaf: &[u8], sent: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let sent: Vec<_> = sent
            .iter()
            .map(|c| rustls::pki_types::CertificateDer::from(c.as_slice()))
            .collect();
        crate::client_pki::useful_intermediates(leaf, &sent)
            .into_iter()
            .map(|c| c.as_ref().to_vec())
            .collect()
    }
}

use std::sync::Arc;

use attenuo_proxy::{ProxyConfig, UpstreamConfig};
use axum::routing::{get, post};
use axum::Router;
use tower_http::trace::TraceLayer;

pub use authz::{Pipeline, PipelineDecision, ServerAuthorizer, SharedPolicy};
pub use auto_prune::auto_prune_once;
pub use config::Config;
pub use state::AppState;
pub use tenant::{TenantCtx, TenantRegistry, TenantState, TenantStores};

/// Build the state and the full router from a config.
///
/// # Errors
///
/// As [`AppState::from_config`].
pub fn build(config: &Config) -> anyhow::Result<(Router, Arc<AppState>)> {
    build_with_clock(config, attenuo_core::clock::system_clock())
}

/// [`build`], with every request check (token, lease and approval expiry, the proxy's
/// session TTL and record windows) reading the time from `clock`. Tests pass a
/// [`attenuo_core::ManualClock`] to step past a TTL instead of sleeping through it.
///
/// # Errors
///
/// As [`AppState::from_config`].
pub fn build_with_clock(
    config: &Config,
    clock: Arc<dyn attenuo_core::Clock>,
) -> anyhow::Result<(Router, Arc<AppState>)> {
    let state = Arc::new(AppState::from_config_with_clock(config, clock)?);
    let router = router(state.clone(), config.upstreams.clone(), config);
    Ok((router, state))
}

/// Tests only: [`build`] with `config`'s `[tenancy]` on, over a store this function marks
/// first, as `attenuo store enable-tenancy` marks it: the store of `[audit] sqlite_path`, or a
/// new file beside the tenants directory for a store in memory. A server never marks its own
/// store: that step cannot be undone and is the operator's. Behind the `testing` feature,
/// which must never be enabled in a release build or any build you run; it exists for the
/// console's browser test of the tenant views (`examples/console_tenants.rs`).
///
/// # Errors
///
/// As [`build`]; a `[tenancy]` section its checks refuse.
#[cfg(feature = "testing")]
pub fn build_with_tenancy_for_tests(config: &Config) -> anyhow::Result<(Router, Arc<AppState>)> {
    let state = Arc::new(AppState::from_config_with_tenancy_for_tests(config)?);
    let router = router(state.clone(), config.upstreams.clone(), config);
    Ok((router, state))
}

/// The full router of the main listener over an existing state: every route of the table
/// above, the admin routes included unless `[admin] listen` moves them to a listener of their
/// own ([`admin_router`]). Then `/admin/*` is not mounted here at all, so the main listener
/// answers it exactly as it answers any path it does not know.
pub fn router(state: Arc<AppState>, upstreams: Vec<UpstreamConfig>, config: &Config) -> Router {
    use routes::{approvals, authzen, renew, token, wellknown};

    let authzen_routes = Router::new()
        .route("/access/v1/evaluation", post(authzen::evaluation))
        .route("/access/v1/evaluations", post(authzen::evaluations))
        .route("/access/v1/search/action", post(authzen::search_action))
        .route_layer(axum::middleware::from_fn(authzen::echo_request_id));
    let mut token_routes = Router::new()
        .route(
            "/token",
            post(token::exchange).layer(axum::middleware::from_fn_with_state(
                state.limits.clone(),
                limits::token_peer_limit,
            )),
        )
        .route("/token/renew", post(renew::renew));
    // One exported span per token and AuthZEN request, only when tracing is on.
    let (authzen_routes, token_routes) = if state.trace.is_some() {
        let layer = axum::middleware::from_fn_with_state(state.clone(), telemetry::trace_route);
        token_routes = token_routes.route_layer(layer.clone());
        (authzen_routes.route_layer(layer), token_routes)
    } else {
        (authzen_routes, token_routes)
    };

    let mut api = Router::new()
        .route("/healthz", get(wellknown::healthz))
        .route("/readyz", get(routes::ops::readyz))
        .route("/leaderz", get(routes::ops::leaderz))
        .route("/.well-known/jwks.json", get(wellknown::jwks))
        .route(
            "/.well-known/attenuo-key-certificates.json",
            get(wellknown::key_certificates),
        )
        .route(
            "/.well-known/attenuo-audit-keys.json",
            get(wellknown::audit_keys),
        )
        .route(
            "/.well-known/authzen-configuration",
            get(wellknown::authzen_configuration),
        )
        .merge(token_routes)
        .route(
            "/approvals/{id}",
            get(approvals::user_get).post(approvals::user_decide),
        )
        .merge(authzen_routes);
    // The default tenant, the only one: its routes have no prefix (ADR-0039 section 3). The
    // handlers reach it through `TenantCtx`; the router is built from it once.
    let tenant = state.tenants().default_tenant();
    if tenant.oauth_discovery.is_some() {
        // `[oauth_discovery]`: only when on; otherwise the paths are unknown.
        api = api
            .route(
                "/.well-known/oauth-protected-resource",
                get(discovery::protected_resource_root),
            )
            .route(
                "/.well-known/oauth-protected-resource/mcp/{server}",
                get(discovery::protected_resource_server),
            )
            .route(
                "/.well-known/oauth-authorization-server",
                get(discovery::authorization_server_metadata),
            );
    }
    if config.admin.on_main_listener() {
        // Never on the forwarding listener (`forwarded::only_served_routes` below).
        api = api.merge(admin_routes(&state));
        // The tenants' admin routes, under `/t/{tenant}/admin/` (ADR-0039 section 4, plan
        // PR 10): where the admin routes are, and only with tenancy on.
        if state.tenancy().is_some() {
            api = api.merge(tenancy::admin_routes::routes(&state, None));
        }
    }
    // The routes of the tenants other than the default, under `/t/{tenant}/` (ADR-0039
    // section 3, plan PR 8): only with tenancy on. Without it the paths are unknown, as before.
    if state.tenancy().is_some() {
        api = api.merge(tenancy::routes::routes(&state));
    }
    // The pages of the users' sign-ins (ADR-0046 section 8): in no released server, since
    // `[connect]` is refused at start.
    if state.connect.is_some() {
        api = api.merge(connect::routes());
    }
    let api = api
        .with_state(state.clone())
        // The span records the route template, never the URI (SR-90).
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(attenuo_proxy::http_trace::request_span)
                .on_failure(attenuo_proxy::http_trace::BoundedOnFailure),
        );

    let authorizer = Arc::new(
        ServerAuthorizer::new(
            tenant.keys.clone(),
            tenant.pipeline.clone(),
            tenant.id().clone(),
        )
        .with_dpop(state.dpop.clone())
        .with_trace(state.trace.clone())
        .with_limits(state.limits.clone(), state.limits.default_tables())
        .with_clients(tenant.clone())
        .with_leadership(state.leadership.clone())
        .with_clock(state.clock.clone()),
    );
    // Validated in `AppState::from_config`.
    let mut proxy_config = config
        .proxy
        .apply(ProxyConfig::new(config.server.listen, upstreams))
        .with_max_request_body_values(state.body_rooms.max_values())
        .with_body_room(state.body_rooms.known_of(None))
        .with_answer_room(state.answer_rooms.of_default());
    // With tenancy on, the default tenant's sessions count in the whole of `[proxy]
    // max_sessions` that the tenants' shares are part of ([`session_shares`]). Off, nothing
    // changes: `max_sessions` alone bounds them.
    if state.tenancy().is_some() {
        proxy_config = proxy_config.with_session_pool(state.session_shares.whole());
    }
    // `kind = "user_exchange"` (ADR-0046).
    if let Some(source) = &tenant.user_exchange {
        proxy_config = user_exchange::give_to_upstreams(source, proxy_config)
            .expect("checked at start: one upstream of this name, with no other credential");
    }
    let proxy = attenuo_proxy::router_with_clock(
        proxy_config
            .with_ext_authz(config.ext_authz.clone())
            // RFC 9728 §5.1 `resource_metadata`, and RFC 9449 §7.2 `DPoP` beside `Bearer`
            // on a request with no token whenever new tokens can be bound to a DPoP key.
            .with_challenges(
                tenant
                    .oauth_discovery
                    .as_ref()
                    .map(|d| d.metadata_urls())
                    .unwrap_or_default(),
                config.token.dpop != config::DpopMode::Off,
            )
            .expect("`Discovery::from_config` checked every metadata URL")
            // RFC 8707 (ADR-0032): a token bound to resources only at its endpoints.
            .with_resource_binding(tenant.resource_indicators.binding().clone())
            // Read at start (`AppState::from_config`); each is used only for its own URL.
            .with_credentials(tenant.upstream_credentials.clone()),
        authorizer,
        state.clock.clone(),
    )
    // The proxy sees the request's client certificate as its thumbprint only, for tokens
    // bound to a certificate (`crate::cert_binding`).
    .layer(axum::middleware::from_fn(cert_binding::expose_to_proxy));
    // `[limits]`: the deadlines inside the in-flight cap, both inside the metrics layer so
    // that their refusals are counted by route like any answer. Main listener only.
    let app = api
        .merge(proxy)
        .layer(axum::middleware::from_fn_with_state(
            state.limits.clone(),
            limits::deadlines,
        ))
        // The self-fence: a node that does not lead answers `503 not_leader` before its
        // handler runs, but on the routes every node serves ([`cluster::gate`]). Inside the
        // in-flight cap: a request that waits there for a takeover reload holds a slot
        // (finding A5).
        .layer(axum::middleware::from_fn_with_state(
            (state.leadership.clone(), cluster::Listener::Main),
            cluster::gate,
        ))
        .layer(axum::middleware::from_fn_with_state(
            limits::Shed {
                limits: state.limits.clone(),
                tenant_admin: config.admin.on_main_listener(),
            },
            limits::shed,
        ));
    takeover::install(&state);
    let app = outer_layers(app, &state);
    // `[server.tls]`: so nothing runs for a request that did not come over TLS (or from a
    // trusted peer of the forwarding listener, whose proxy ended TLS).
    let app = if state.main_tls.is_some() {
        app.layer(axum::middleware::from_fn_with_state(
            tls::SERVER_TLS,
            listen::require_tls,
        ))
    } else {
        app
    };
    // `[server.forwarded_client_cert]`: outermost, so on the forwarding listener a route that
    // is not listed answers as an unknown path before anything else runs.
    let app = if state.forwarded.is_some() {
        app.layer(axum::middleware::from_fn(forwarded::only_served_routes))
    } else {
        app
    };
    // Around everything, so that the answers of the layers have the headers too.
    if state.connect.is_some() {
        app.layer(axum::middleware::from_fn(connect::with_headers))
    } else {
        app
    }
}

/// The router of the `[admin] listen` listener (S-1): the admin routes of the table above
/// behind the same `require_admin` layer, response headers, request span, metrics and
/// `DPoP-Nonce` header as on the main listener, and nothing else (no `/healthz`, `/readyz` or
/// discovery; any other path answers as an unknown path does on the main listener). [`run`]
/// serves it when `[admin] listen` is set.
pub fn admin_router(state: Arc<AppState>) -> Router {
    let mut admin = admin_routes(&state);
    // The tenants' admin routes, under `/t/{tenant}/admin/`: only with tenancy on. Each takes a
    // place of its tenant's admin share (a revoke one of its kept places first, after the gate);
    // no other route here has a cap.
    if state.tenancy().is_some() {
        admin = admin.merge(tenancy::admin_routes::routes(&state, Some(&state.limits)));
    }
    let admin = admin
        .with_state(state.clone())
        // The span records the route template, never the URI (SR-90).
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(attenuo_proxy::http_trace::request_span)
                .on_failure(attenuo_proxy::http_trace::BoundedOnFailure),
        )
        // `[limits] request_body_timeout_seconds` (the `/admin/*` routes have no handler
        // deadline): a body that trickles in does not hold a request open.
        .layer(axum::middleware::from_fn_with_state(
            state.limits.clone(),
            limits::deadlines,
        ))
        .layer(axum::middleware::from_fn_with_state(
            (state.leadership.clone(), cluster::Listener::Admin),
            cluster::gate,
        ));
    takeover::install(&state);
    outer_layers(admin, &state)
}

/// Every `/admin/*` route of the table above, behind [`routes::admin::require_admin`]. Mounted
/// on the main listener ([`router`]) or on its own ([`admin_router`]), never on both.
fn admin_routes(state: &Arc<AppState>) -> Router<Arc<AppState>> {
    use routes::{
        admin, approvals, dev_root, encryption_keys, keys, policies, retention, rewrap, tls_reload,
    };

    let mut admin_routes = Router::new()
        .route("/admin/whoami", get(admin::whoami))
        .route("/admin/leases/revoke", post(admin::revoke_by_selector))
        .route("/admin/leases/{lease_id}", get(admin::lease_status))
        .route("/admin/leases/{lease_id}/revoke", post(admin::revoke_lease))
        .route("/admin/leases/{lease_id}/tree", get(admin::lease_tree))
        .route("/admin/budgets/refund", post(admin::refund_budget))
        .route(
            "/admin/connections/delete",
            post(connect::deletion::delete_connections),
        )
        .route("/admin/audit", get(admin::audit_range))
        .route("/admin/audit/verify", get(admin::audit_verify))
        .route("/admin/audit/entries/{seq}", get(admin::audit_entry))
        .route("/admin/audit/records/{id}", get(admin::audit_record))
        .route("/admin/audit/checkpoints", get(admin::audit_checkpoints))
        .route("/admin/audit/checkpoint", get(admin::audit_checkpoint))
        .route("/admin/audit/export", get(admin::audit_export))
        .route("/admin/audit/export/sinks", get(admin::audit_export_sinks))
        .route("/admin/audit/prune/plan", get(retention::prune_plan))
        .route("/admin/audit/prune", post(retention::prune))
        .route("/admin/audit/anchors", get(retention::anchors))
        .route("/admin/encryption/keys", get(encryption_keys::export_keys))
        .route("/admin/encryption/rewrap", post(rewrap::rewrap))
        .route("/admin/policies", get(policies::get_policies))
        .route("/admin/policies/check", get(policies::check_policies))
        .route(
            "/admin/policies/evaluate",
            post(policies::evaluate_policies),
        )
        .route("/admin/policies/reload", post(admin::reload_policies))
        .route("/admin/operators/reload", post(admin::reload_operators))
        .route("/admin/agents/reload", post(admin::reload_agents))
        .route("/admin/keys/reload", post(keys::reload_keys))
        .route("/admin/tls/reload", post(tls_reload::reload_tls))
        .route("/admin/cluster", get(cluster_status::cluster_status))
        .route(
            "/admin/console/sessions/revoke",
            post(console_oidc::revoke_sessions),
        )
        .route("/admin/console/accounts", get(scim::admin::list_accounts))
        .route("/admin/console/groups", get(scim::admin::list_groups))
        .route("/admin/approvals", get(approvals::admin_list))
        .route(
            "/admin/approvals/{id}",
            get(approvals::admin_get).post(approvals::admin_decide),
        );
    if state.dev_allow_root_mint {
        admin_routes = admin_routes.route("/admin/root-token", post(dev_root::mint_root));
    }
    // The platform routes of the tenant registry: only with tenancy on (ADR-0039, plan PR 6).
    // Without it the paths are unknown, as before.
    if state.tenancy().is_some() {
        admin_routes = admin_routes
            .route("/admin/tenants", get(tenancy::admin::list_tenants))
            .route(
                "/admin/tenants/reload",
                post(tenancy::admin::reload_tenants),
            )
            .route(
                "/admin/tenants/{tenant}/access",
                post(tenancy::access::grant_access),
            )
            .route(
                "/admin/tenants/{tenant}/retire",
                post(tenancy::names::retire),
            )
            .route("/admin/guard/reload", post(tenancy::guard::reload_guard))
            .merge(routes::platform_chain::reads())
            .route(
                "/admin/platform/keys/reload",
                post(tenancy::platform_keys::reload_platform_keys),
            );
    }
    admin_routes
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            admin::require_admin,
        ))
        // Added last, so it wraps `require_admin` and its 401/403 answers get the headers too.
        .route_layer(axum::middleware::from_fn(admin::admin_response_headers))
}

/// The layers around everything the main and the admin listener serve, unknown paths included.
/// With `[server.forwarded_client_cert]`, [`forwarded::headers`] is one of them: it reads the
/// `Client-Cert` headers on the forwarding listener and refuses them anywhere else.
fn outer_layers(app: Router, state: &Arc<AppState>) -> Router {
    let app = app
        .layer(axum::middleware::from_fn_with_state(
            state.dpop.clone(),
            dpop::nonce_header,
        ))
        // Counts and logs the failed client authentications the answers refuse.
        .layer(axum::middleware::from_fn_with_state(
            state.limits.clone(),
            failed_auth::observe,
        ));
    with_forwarded_headers(app, state)
        .layer(axum::middleware::from_fn_with_state(
            state.metrics.clone(),
            metrics::track_http,
        ))
        // Outermost, so it sees every answer, the early refusals of the layers above included.
        .layer(axum::middleware::from_fn(early_close::mark_early_refusal))
}

/// `app` with [`forwarded::headers`] when `[server.forwarded_client_cert]` is set; `app` as it
/// is otherwise, so a server without the section treats the headers exactly as before.
pub(crate) fn with_forwarded_headers(app: Router, state: &AppState) -> Router {
    match &state.forwarded {
        Some(f) => app.layer(axum::middleware::from_fn_with_state(
            f.pki.clone(),
            forwarded::headers,
        )),
        None => app,
    }
}

/// Start the `[audit] checkpoint_interval_seconds` timer: every `period`, ask the audit log's
/// signer for a checkpoint of the head if entries were appended since the newest checkpoint,
/// and wait for it at most `SIGNING_BUDGET`. (The `checkpoint_every` boundaries are signed by
/// that signer after each commit that reaches one, ADR-0037 section 6.) Dropping the handle
/// does not stop it; abort it to stop. [`run`] stops its own timer between ticks instead, so
/// that no request is cut off halfway.
pub fn spawn_checkpointer(
    state: Arc<AppState>,
    period: std::time::Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(checkpoint_ticks(state, period, std::future::pending()))
}

/// The timer of [`spawn_checkpointer`], until `stop` resolves. `stop` is only looked at
/// between ticks: a signing in progress on the blocking pool finishes first, so that when this
/// returns nothing it started still holds the state.
async fn checkpoint_ticks(
    state: Arc<AppState>,
    period: std::time::Duration,
    stop: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(stop);
    // Quiet while the node does not lead; at once after a takeover (ADR-0037 section 2).
    let mut timer = cluster::JobTimer::new(period, &state.leadership);
    loop {
        // Each run acts in the term it was started in, and no other.
        let scope = tokio::select! {
            () = &mut stop => return,
            scope = timer.next(&state.leadership) => scope,
        };
        state
            .leadership
            .counters()
            .job_ran(cluster::Job::Checkpoint);
        // Each result is logged by the run itself.
        let _ = cluster::scoped(scope, state.blocking(checkpoint_tick)).await;
    }
}

/// What one run of the checkpoint timer did: the default chain's answer, then that of the
/// tenants' chains and the platform chain.
type TickResult = (
    Result<Option<attenuo_audit::Checkpoint>, attenuo_audit::AuditError>,
    Result<usize, attenuo_audit::AuditError>,
);

/// One run of the checkpoint timer: a checkpoint of the default chain's head, then of the
/// head of every tenant's chain, and of the platform chain, that moved since its newest
/// checkpoint (ADR-0039 section 6, point 7), each logged. All of them are asked for at once;
/// the store's signer serves them in turn, a few a pass. A failure on one does not stop the
/// other.
fn checkpoint_tick(s: &AppState) -> TickResult {
    let now = time::OffsetDateTime::now_utc();
    let log = s.unscoped_audit();
    let default = log.checkpoint_if_new(now);
    match &default {
        Ok(Some(cp)) => tracing::info!(seq = cp.seq, kid = %cp.kid, "audit checkpoint signed"),
        Ok(None) => {}
        Err(e) => tracing::error!(error = %e, "signing an audit checkpoint failed"),
    }
    let tenants = log.chains_checkpoint_if_new(now);
    match &tenants {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            chains = n,
            "audit checkpoints of the tenants' chains and the platform chain signed"
        ),
        Err(e) => {
            tracing::error!(
                error = %e,
                "signing the audit checkpoints of the tenants' chains and the platform chain failed"
            )
        }
    }
    (default, tenants)
}

/// Default of `[leases] maintenance_interval_seconds`: how often the lease maintenance ticker
/// runs ([`spawn_lease_maintenance`]).
pub const LEASE_MAINTENANCE_PERIOD: std::time::Duration = std::time::Duration::from_secs(60);

/// Default of `[leases] maintenance_batch_rows`: rows one pruning pass looks at (session
/// bindings, leases, or run state), one short write transaction each. A lease pass also reads and deletes the whole tree of every top lease
/// among them; a run-state pass, every charge-log row of each charged decision among them.
pub const LEASE_PRUNE_BATCH: usize = 1_000;

/// Default of `[leases] maintenance_max_passes`: most passes of each kind in one run of the
/// ticker, so one run looks at no more than `maintenance_batch_rows * maintenance_max_passes`
/// rows (100,000 by default) of each table before it waits for the next period.
pub const LEASE_PRUNE_MAX_PASSES: usize = 100;

/// Run pruning passes on the blocking pool until one reaches the end of its table or
/// `[leases] maintenance_max_passes` have run. `pass` returns what it deleted and whether it
/// wrapped; `count` adds what one pass deleted to its metrics (and returns the total, for
/// the return value and the log line). Returns the total deleted.
async fn prune_in_passes<F, P>(
    state: &Arc<AppState>,
    what: &'static str,
    pass: F,
    count: fn(&metrics::Metrics, P) -> u64,
) -> u64
where
    F: Fn(
            &AppState,
            &attenuo_core::TenantId,
            time::OffsetDateTime,
        ) -> Result<(P, bool), attenuo_audit::AuditError>
        + Copy
        + Send
        + 'static,
    P: Send + 'static,
{
    let mut total = 0;
    // Each tenant's rows in passes of their own: a pass names its tenant (ADR-0039 section 7),
    // and one tenant's passes never reach another's rows.
    // Every registered tenant, not only those with state in memory: a tenant's rows outlive a
    // build of its routes, and a disabled tenant keeps its state (ADR-0039 section 2).
    for id in state.tenants().ids() {
        for _ in 0..state.lease_maintenance.max_passes {
            let now = state.now();
            let t = id.clone();
            match state.blocking(move |s| pass(s, &t, now)).await {
                Ok((pruned, wrapped)) => {
                    total += count(&state.metrics, pruned);
                    if wrapped {
                        break;
                    }
                }
                Err(e) => {
                    tracing::error!(error = %e, tenant = %id.as_str(), "pruning {what} failed");
                    break;
                }
            }
            tokio::task::yield_now().await;
        }
    }
    if total > 0 {
        tracing::info!(pruned = total, "pruned {what} of ended chains");
    }
    total
}

/// With tenancy on, drop the expired MCP sessions of every proxy counted in the shares of
/// `[proxy] max_sessions` (the default tenant's and each tenant's), so each gives its places
/// back within one run of the lease maintenance timer, however quiet its proxy is. In memory
/// only; nothing with tenancy off.
pub(crate) fn sweep_session_shares(state: &AppState) {
    if state.tenancy().is_some() {
        state.session_shares.sweep(state.clock.now());
    }
}

/// One run of session retention (`[leases] session_retention_seconds`): pruning passes of
/// `[leases] maintenance_batch_rows` bindings, each its own write transaction on the blocking
/// pool, until a pass reaches the end of the table or `maintenance_max_passes` have run. The
/// next run continues where this one stopped. Counts every deleted binding in
/// `lease_sessions_pruned_total` and returns how many it deleted; 0 when retention is off.
pub async fn prune_session_bindings(state: &Arc<AppState>) -> u64 {
    let Some(retention) = state.session_retention else {
        return 0;
    };
    prune_in_passes(
        state,
        "session bindings",
        move |s, tenant, now| {
            let batch = s.lease_maintenance.batch_rows;
            let p = s
                .unscoped_leases()
                .prune_sessions(tenant, now, retention, batch)?;
            Ok((p.pruned, p.wrapped))
        },
        |m, n| {
            m.lease_sessions_pruned(n);
            n
        },
    )
    .await
}

/// One run of lease retention (`[leases] retention_seconds`): passes of
/// [`StoreRetention::prune_leases`](attenuo_audit::StoreRetention::prune_leases) over
/// `maintenance_batch_rows` lease rows each (looked at, read to decide a run, or deleted),
/// bounded like [`prune_session_bindings`]. A lease tree goes whole once every lease in it
/// ended (revoked or expired) longer ago than the retention, with its subjects and bindings;
/// a tree wider than a pass is read to the end and then deleted over several passes, children
/// first, and may carry over to the next run. Counts every deleted lease in
/// `leases_pruned_total` and returns how many it deleted; 0 when retention is off.
pub async fn prune_lease_registry(state: &Arc<AppState>) -> u64 {
    let Some(retention) = state.lease_retention else {
        return 0;
    };
    prune_in_passes(
        state,
        "leases",
        move |s, tenant, now| {
            let batch = s.lease_maintenance.batch_rows;
            let p = s
                .unscoped_leases()
                .prune_leases(tenant, now, retention, batch)?;
            Ok((p.pruned, p.wrapped))
        },
        |m, n| {
            m.leases_pruned(n);
            n
        },
    )
    .await
}

/// One run of run-state retention (`[leases] run_state_retention_seconds`): passes of
/// [`StoreRetention::prune_run_state`](attenuo_audit::StoreRetention::prune_run_state) over
/// `maintenance_batch_rows` rows each, bounded like [`prune_session_bindings`]. Run-limit
/// counters, the charge log and approvals go once the leases they belong to are gone from the
/// registry and they are older than the retention; nothing of a lease still in the registry
/// is touched. Counts each kind in `run_state_pruned_total{kind}` and returns how many rows
/// (counters, charge-log entries and approvals together) it deleted; 0 when retention is off.
pub async fn prune_run_state(state: &Arc<AppState>) -> u64 {
    let Some(retention) = state.run_state_retention else {
        return 0;
    };
    prune_in_passes(
        state,
        "run-limit counters, charges and approvals",
        move |s, tenant, now| {
            let batch = s.lease_maintenance.batch_rows;
            let p = s
                .unscoped_leases()
                .prune_run_state(tenant, now, retention, batch)?;
            Ok((p, p.wrapped))
        },
        |m, p| {
            m.run_state_pruned(p.pruned_counters, p.pruned_charges, p.pruned_approvals);
            p.pruned_counters + p.pruned_charges + p.pruned_approvals
        },
    )
    .await
}

/// One run of per-user window retention (`[leases] user_window_retention_seconds`, run limits
/// phase 3): passes of
/// [`StoreRetention::prune_user_windows`](attenuo_audit::StoreRetention::prune_user_windows), bounded
/// like [`prune_run_state`]. A window and its charges go once the window ended longer ago than
/// the retention; an open window is never touched. Counts what it deleted in
/// `run_state_pruned_total{kind="user_window"}` and returns it; 0 when retention is off.
pub async fn prune_user_windows(state: &Arc<AppState>) -> u64 {
    let Some(retention) = state.user_window_retention else {
        return 0;
    };
    prune_in_passes(
        state,
        "per-user windows",
        move |s, tenant, now| {
            let batch = s.lease_maintenance.batch_rows;
            let p = s
                .unscoped_leases()
                .prune_user_windows(tenant, now, retention, batch)?;
            Ok((p, p.wrapped))
        },
        |m, p| {
            let n = p.pruned_windows + p.pruned_charges;
            m.user_windows_pruned(n);
            n
        },
    )
    .await
}

/// One pass over the console's sessions and the marks of used sign-ins (`[admin_ui.oidc]`):
/// deletes up to `[leases] maintenance_batch_rows` marks whose time is over and as many sessions
/// that ended (by the server's clock), so rows nobody comes back for do not stay. A sign-in so
/// old and a session that ended are already refused when used; this only clears the rows. Returns how many rows it
/// deleted; 0 without console sign-in.
pub async fn prune_console_sessions(state: &Arc<AppState>) -> u64 {
    let Some(oidc) = state.console_oidc() else {
        return 0;
    };
    let now = state.now().unix_timestamp();
    match oidc
        .sessions()
        .prune(now, state.lease_maintenance.batch_rows)
        .await
    {
        Ok(p) => {
            let n = u64::try_from(p.used_sign_ins + p.sessions).unwrap_or(u64::MAX);
            if n > 0 {
                tracing::info!(
                    used_sign_ins = p.used_sign_ins,
                    sessions = p.sessions,
                    "pruned console sessions that ended and old marks of used sign-ins"
                );
            }
            n
        }
        Err(e) => {
            tracing::error!(error = %e, "pruning console sessions and marks of used sign-ins failed");
            0
        }
    }
}

/// One run of the deletes of a committed prune of the audit log (`[audit.retention]`,
/// ADR-0015): transactions of `[audit.retention] batch_rows` rows each, at most `[leases]
/// maintenance_max_passes` of them, yielding between them so appends take the write gate in
/// between. The state is in the file, so a restart resumes where the last batch stopped; the
/// last batch sets the anchor `done`. Counts what it deleted in `audit_pruned_entries_total`
/// and returns it; 0 when no prune is deleting.
pub async fn prune_audit_log(state: &Arc<AppState>) -> u64 {
    let batch = usize::try_from(state.retention.batch_rows).unwrap_or(usize::MAX);
    let mut total = 0;
    let mut through = None;
    for _ in 0..state.lease_maintenance.max_passes {
        match state
            .blocking(move |s| s.unscoped_audit().prune_step(batch))
            .await
        {
            Ok(step) => {
                total += step.deleted;
                state.metrics.audit_pruned_entries(step.deleted);
                through = step.through_seq.or(through);
                if step.done {
                    if let Some(b) = step.through_seq {
                        tracing::info!(
                            through = b,
                            "audit prune done: every pruned row is deleted"
                        );
                    }
                    break;
                }
                if step.through_seq.is_none() {
                    break;
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "deleting pruned audit rows failed");
                break;
            }
        }
        tokio::task::yield_now().await;
    }
    if total > 0 {
        tracing::info!(deleted = total, through = ?through, "deleted pruned audit rows");
    }
    total
}

/// Whether [`run`] starts the lease maintenance timer: a retention or a prune is set, a
/// prune is deleting, console sign-in is on, tenancy is on (its runs sweep the proxies'
/// expired sessions out of the shares of `[proxy] max_sessions`), or the node has a lease.
///
/// A prune's deletes resume after a restart even if `prune` was turned off since. A node with
/// a lease cannot read that on a standby (its stores are fenced), and may take over a prune
/// another node left deleting: it always starts the timer, which is quiet until the node
/// leads and runs at once at each takeover (running the takeover reload with no request
/// needed).
#[doc(hidden)]
pub fn maintenance_timer_wanted(state: &AppState) -> bool {
    let prune_deleting = || {
        state
            .unscoped_audit()
            .newest_anchor()
            .ok()
            .flatten()
            .is_some_and(|a| a.state == attenuo_audit::AnchorState::Deleting)
    };
    state.session_retention.is_some()
        || state.lease_retention.is_some()
        || state.run_state_retention.is_some()
        || state.user_window_retention.is_some()
        || state.retention.prune != config::PruneMode::Off
        || state.leadership.has_lease()
        || state.console_oidc().is_some()
        || state.tenancy().is_some()
        || prune_deleting()
}

/// Start the lease maintenance ticker: every `[leases] maintenance_interval_seconds`, the
/// sweep of the proxies' expired sessions (tenancy on), then [`prune_session_bindings`], then
/// [`prune_lease_registry`], then [`prune_run_state`], then [`prune_user_windows`], then
/// [`prune_console_sessions`], then [`prune_audit_log`] (each does nothing when its retention
/// is 0, or when no prune of the audit log is deleting). Sessions go first, so a binding whose
/// chain is about to be pruned is counted as a session; run state goes last, since it is only
/// pruned once its leases are gone. Dropping the handle does not stop it; abort it to stop.
/// [`run`] stops its own ticker between runs instead.
pub fn spawn_lease_maintenance(state: Arc<AppState>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(maintenance_ticks(state, std::future::pending()))
}

/// The ticker of [`spawn_lease_maintenance`], until `stop` resolves. `stop` is only looked at
/// between runs, as in [`checkpoint_ticks`]: a run in progress finishes its passes first.
async fn maintenance_ticks(state: Arc<AppState>, stop: impl std::future::Future<Output = ()>) {
    tokio::pin!(stop);
    // Quiet while the node does not lead; at once after a takeover (ADR-0037 section 2).
    let mut timer = cluster::JobTimer::new(state.lease_maintenance.interval, &state.leadership);
    loop {
        // Each run acts in the term it was started in, and no other.
        let scope = tokio::select! {
            () = &mut stop => return,
            scope = timer.next(&state.leadership) => scope,
        };
        state
            .leadership
            .counters()
            .job_ran(cluster::Job::LeaseMaintenance);
        cluster::scoped(scope, async {
            sweep_session_shares(&state);
            prune_session_bindings(&state).await;
            prune_lease_registry(&state).await;
            prune_run_state(&state).await;
            prune_user_windows(&state).await;
            prune_console_sessions(&state).await;
            prune_audit_log(&state).await;
        })
        .await;
    }
}

/// The timer of the keys of `[encryption]` ([`encryption::service::Encryption::run`]), every
/// `period`, or every [`encryption::service::Encryption::period`] with `None`, until `stop`
/// resolves; it ends at once without the section. It also runs when a record about an
/// outage waits, and on a node that does not lead, which lets go of its keys. A key service
/// that hangs holds a thread for blocking work until the call's own deadline, and neither the
/// runs' caller nor the stop, which does not wait for a run in progress.
async fn key_ticks(
    state: Arc<AppState>,
    period: Option<std::time::Duration>,
    stop: impl std::future::Future<Output = ()>,
) {
    let Some(keys) = state.encryption().keys().cloned() else {
        return;
    };
    let leadership = Arc::clone(&state.leadership);
    // The run holds the keys and not the state: a stop that goes past it can drop the state.
    drop(state);
    tokio::pin!(stop);
    let period = period.unwrap_or_else(|| keys.period());
    let mut timer = cluster::JobTimer::new(period, &leadership);
    let mut idle = tokio::time::interval(period);
    // It is asked all the time, also while the node serves; one run is due after a gap, not one
    // for each period of it.
    idle.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let scope = tokio::select! {
            () = &mut stop => return,
            scope = timer.next(&leadership) => scope,
            () = keys.record_due() => leadership
                .serving()
                .map(|(term, epoch)| cluster::Scope::Term { term, epoch }),
            () = tick_not_serving(&mut idle, &leadership) => None,
        };
        let run = keys.clone();
        let run = cluster::scoped(scope, async move {
            let carry = telemetry::Carry::capture();
            let work = move || state::on_blocking_thread(|| carry.run(|| run.run()));
            tokio::task::spawn_blocking(work).await
        });
        tokio::select! {
            () = &mut stop => return,
            ran = run => if ran.is_err() {
                tracing::error!("a run of the timer of [encryption] panicked; it goes on");
            },
        }
        if keys.has_other_run_limit_keys() {
            leadership.give_up(
                "the keys of the run limits in the store are not the ones this node opened (an \
                 import replaced them since, for example): restart the node",
            );
        }
    }
}

/// Resolves at a tick of `idle` at which the node does not serve. The role is asked at each
/// tick: a wait that began while the node led ends once it lost its lease.
async fn tick_not_serving(idle: &mut tokio::time::Interval, leadership: &cluster::Leadership) {
    loop {
        idle.tick().await;
        if leadership.serving().is_none() {
            return;
        }
    }
}

/// How long `[audit.sink]`, `[approvals.notify]`, `[leases.notify]` and `[[audit.export]]`
/// keep delivering what they have queued after a shutdown signal. They share this one grace:
/// [`run`] stops them side by side, by the same deadline.
pub const SINK_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// How long in-flight requests get to finish after a shutdown signal.
pub const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long [`serve`] waits, once [`run`] has returned, for the state to be dropped and the
/// single-writer fence released. After a clean drain nothing is left to wait for; only
/// requests abandoned at [`DRAIN_TIMEOUT`], what the console finishes for a client that
/// went away, and an `[[audit.export]]` sink whose key service has not answered yet can still
/// hold the state or its stores, until they end.
pub const RELEASE_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// How many threads the server's runtime may start for blocking work (they start when needed
/// and end when idle). Tokio's own 512, and with tenancy on one more for each request that
/// `[limits] max_in_flight` lets in: a call waits for its turn on a thread of
/// its own (`authz::turns`), and with fewer threads than such calls one tenant's could keep
/// every thread from the others. The 512 are for what does not count there: the records of
/// streamed answers, of which a tenant has at most 64 at once, and the console's and the
/// listeners' own work. At most 10,000, so with a `max_in_flight` over 9,488 there are fewer.
pub fn blocking_threads(config: &Config) -> usize {
    const TOKIO: usize = 512;
    const MOST: usize = 10_000;
    if !config.tenancy.as_ref().is_some_and(|t| t.enabled) {
        return TOKIO;
    }
    match usize::try_from(config.limits.max_in_flight) {
        // No cap on the requests.
        Ok(0) | Err(_) => MOST,
        Ok(n) => n.saturating_add(TOKIO).min(MOST),
    }
}

/// Bind `[server] listen` and serve until SIGINT or SIGTERM, then drain for [`DRAIN_TIMEOUT`]
/// and stop as [`run`] does. Returns once the state has been dropped, so the database's
/// single-writer fence is released before this returns (a supervisor or an embedder can start
/// the next server on the same file at once); only a request still running after the
/// drain, what the console finishes for a client that went away, or an `[[audit.export]]` sink
/// that waits for a key service, can keep it, and that is logged after [`RELEASE_GRACE`].
///
/// # Errors
///
/// When [`build`] fails, when `[server] listen` (or the metrics, admin or admin UI listener)
/// cannot be bound, or when serving fails with an I/O error. A failed final WAL checkpoint is logged, not
/// returned.
pub async fn serve(config: Config) -> anyhow::Result<()> {
    let (app, state) = build(&config)?;
    let listener = tokio::net::TcpListener::bind(config.server.listen).await?;
    let fence = state.store_fence().map(std::path::Path::to_path_buf);
    let released = state.released();
    let res = run(&config, state, app, listener, shutdown_signal()).await;
    match tokio::time::timeout(RELEASE_GRACE, released).await {
        Ok(()) => {
            if let Some(lock) = fence {
                tracing::info!(lock = %lock.display(), "single-writer fence released");
            }
        }
        Err(_) => tracing::warn!(
            "requests or console sign-ins still running after the drain, or an [[audit.export]] \
             sink that waits for a key service, hold the server's stores: the database stays open and fenced until \
             they end or the process exits"
        ),
    }
    res
}

/// Serve `app` (built over `state` by [`build`]) on `listener` with everything [`serve`] runs
/// next to it (the checkpoint timer, lease maintenance, the `[metrics]`, `[admin] listen` and
/// `[admin_ui]` listeners) until `shutdown` resolves; then drain every listener for [`DRAIN_TIMEOUT`] and
/// stop. This is [`serve`] without the binding of `[server] listen` and the signal handling,
/// for an embedder that runs the server in its own process and stops it itself. With
/// `[server.tls]`, `listener` speaks TLS with the certificate and key `state` read at
/// startup; with `[admin_ui.tls]`, so does the console listener with its own, and with
/// `[admin_ui.scim.tls]` the identity provider's. The other
/// listeners always speak plain HTTP. With
/// `[server.forwarded_client_cert]`, `app` is served on that listener too, to its trusted
/// peers only (the `forwarded` module); it should be the router [`build`] made over `state`, whose
/// layers read the `Client-Cert` headers there and refuse them on `listener`.
///
/// When it returns, everything it started has finished and been dropped: the listeners are
/// closed, their connections drained (or, past the drain timeout, abandoned), the timers stopped
/// between ticks and awaited, `[audit.sink]`, `[approvals.notify]` and `[leases.notify]` stopped
/// side by side within one shared grace ([`SINK_SHUTDOWN_GRACE`]), and the WAL checkpointed. `run` drops its own reference to `state` last, so once the caller
/// drops its references too the state goes, its stores close and the single-writer fence is
/// released; [`AppState::released`] resolves at that point.
///
/// # Errors
///
/// When the metrics, admin, admin UI, identity provider's or forwarding listener cannot be bound (nothing has
/// started then), or when serving fails with an I/O error. A failed final WAL checkpoint is
/// logged, not returned.
pub async fn run(
    config: &Config,
    state: Arc<AppState>,
    app: Router,
    listener: tokio::net::TcpListener,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let main = match state.main_tls.clone() {
        Some(tls) => listen::Transport::Tls(tls, state.metrics.clone()),
        None => listen::Transport::Plain,
    };
    tracing::info!(
        addr = %listener.local_addr()?,
        tls = main.is_tls(),
        upstreams = config.upstreams.len(),
        "attenuo server listening"
    );
    let metrics_listener = if config.metrics.enabled {
        let l = tokio::net::TcpListener::bind(config.metrics.listen).await?;
        tracing::info!(addr = %l.local_addr()?, "metrics listening (unauthenticated)");
        Some(l)
    } else {
        None
    };
    let admin_listener = match config.admin.listen {
        Some(addr) => {
            let l = tokio::net::TcpListener::bind(addr).await?;
            tracing::info!(
                addr = %l.local_addr()?,
                "admin API listening (/admin/*, not on the main listener)"
            );
            Some(l)
        }
        None => None,
    };
    let forwarding_listener = match &state.forwarded {
        Some(f) => {
            let l = tokio::net::TcpListener::bind(f.listen).await?;
            tracing::info!(
                addr = %l.local_addr()?,
                trusted_peers = f.peers.len(),
                "forwarding listener for proxied client certificates (plain HTTP, \
                 Client-Cert headers from trusted_peers only)"
            );
            Some((l, f.peers.clone()))
        }
        None => None,
    };
    let scim_listener = match (&config.admin_ui.scim, state.console_scim()) {
        (Some(section), Some(_)) => {
            let l = tokio::net::TcpListener::bind(section.listen).await?;
            tracing::info!(
                addr = %l.local_addr()?,
                tls = state.scim_tls.is_some(),
                "identity provider's listener for the accounts of the console (/scim/v2/*)"
            );
            Some(l)
        }
        _ => None,
    };
    let console_listener = if config.admin_ui.enabled {
        let l = tokio::net::TcpListener::bind(config.admin_ui.listen).await?;
        tracing::info!(
            addr = %l.local_addr()?,
            allow_write = config.admin_ui.allow_write,
            tls = state.console_tls.is_some(),
            "admin console listening at /admin/ui/"
        );
        Some(l)
    } else {
        None
    };
    // One stop for everything started here: set when `shutdown` resolves, and seen as set too
    // once the sender is dropped (the main listener failing ends `serve_until` early).
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let stopped = move || {
        let mut rx = stop_rx.clone();
        async move {
            let _ = rx.wait_for(|stop| *stop).await;
        }
    };
    let header_read_timeout = config.limits.header_read_timeout();
    let mut tasks: Vec<(&str, tokio::task::JoinHandle<anyhow::Result<()>>)> = Vec::new();
    if !state.checkpoint_interval.is_zero() {
        let ticks = checkpoint_ticks(state.clone(), state.checkpoint_interval, stopped());
        tasks.push((
            "checkpoint timer",
            tokio::spawn(async move {
                ticks.await;
                Ok(())
            }),
        ));
    }
    if state.encryption().keys().is_some() {
        let ticks = key_ticks(state.clone(), None, stopped());
        tasks.push((
            "encryption keys",
            tokio::spawn(async move {
                ticks.await;
                Ok(())
            }),
        ));
    }
    if state.checkpoint_sink.is_some() {
        let ticks = sink::owed::owed_ticks(state.clone(), sink::owed::Pace::default(), stopped());
        tasks.push((
            "checkpoint sink",
            tokio::spawn(async move {
                ticks.await;
                Ok(())
            }),
        ));
    }
    if cluster_status::reports(&state) {
        let ticks = cluster_status::report_ticks(state.clone(), stopped());
        tasks.push((
            "cluster report",
            tokio::spawn(async move {
                ticks.await;
                Ok(())
            }),
        ));
    }
    if maintenance_timer_wanted(&state) {
        let ticks = maintenance_ticks(state.clone(), stopped());
        tasks.push((
            "lease maintenance",
            tokio::spawn(async move {
                ticks.await;
                Ok(())
            }),
        ));
    }
    if state.tenancy().is_some() {
        // A tenant's notifier that could not start is tried again now and then.
        let ticks = tenancy::workers::retry_held_ticks(state.clone(), stopped());
        tasks.push((
            "tenant notifier retry",
            tokio::spawn(async move {
                ticks.await;
                Ok(())
            }),
        ));
    }
    if state.retention.prune == config::PruneMode::Auto {
        let ticks = auto_prune::auto_prune_ticks(state.clone(), stopped());
        tasks.push((
            "automatic audit prune",
            tokio::spawn(async move {
                ticks.await;
                Ok(())
            }),
        ));
    }
    if config.store.pod_label && state.leadership.has_lease() {
        let target = pod_label::Target::from_env(|v| std::env::var(v).ok())?;
        let labeller = pod_label::Labeller::new(target)?;
        let labels = pod_label::run(state.clone(), labeller, stopped());
        tasks.push((
            "pod label",
            tokio::spawn(async move {
                labels.await;
                Ok(())
            }),
        ));
    }
    use listen::Transport::Plain;
    if let Some(l) = metrics_listener {
        let app = with_forwarded_headers(metrics::router(state.metrics.clone()), &state);
        let until = serve_and_release(l, app, Plain, stopped(), DRAIN_TIMEOUT, header_read_timeout);
        tasks.push(("metrics listener", tokio::spawn(until)));
    }
    if let Some(l) = admin_listener {
        let app = admin_router(state.clone());
        let until = serve_and_release(l, app, Plain, stopped(), DRAIN_TIMEOUT, header_read_timeout);
        tasks.push(("admin listener", tokio::spawn(until)));
    }
    if let Some(l) = console_listener {
        let app = admin_ui::router(state.clone(), config);
        // `[admin_ui.tls]`: HTTPS only, as the main listener with `[server.tls]`. A plain
        // request fails its handshake and gets no answer.
        let transport = match state.console_tls.clone() {
            Some(tls) => listen::Transport::Tls(tls, state.metrics.clone()),
            None => Plain,
        };
        let until = serve_and_release(
            l,
            app,
            transport,
            stopped(),
            DRAIN_TIMEOUT,
            header_read_timeout,
        );
        tasks.push(("admin console listener", tokio::spawn(until)));
    }
    if let Some(l) = scim_listener {
        // `[admin_ui.scim.tls]`, as the console listener with its own.
        let transport = match state.scim_tls.clone() {
            Some(tls) => listen::Transport::Tls(tls, state.metrics.clone()),
            None => Plain,
        };
        let until = serve_and_release(
            l,
            scim::router(state.clone()),
            transport,
            stopped(),
            DRAIN_TIMEOUT,
            header_read_timeout,
        );
        tasks.push(("identity provider's listener", tokio::spawn(until)));
    }
    if let Some((l, peers)) = forwarding_listener {
        // The main router itself: one set of routes, proxy sessions and limits for both
        // listeners. Its admin routes answer as unknown paths here, and only this listener's
        // requests carry `listen::ServedForwarded`.
        let until = serve_and_release(
            l,
            app.clone(),
            listen::Transport::Forwarded(peers),
            stopped(),
            DRAIN_TIMEOUT,
            header_read_timeout,
        );
        tasks.push(("forwarding listener", tokio::spawn(until)));
    }
    let res = serve_and_release(
        listener,
        app,
        main,
        async move {
            shutdown.await;
            let _ = stop_tx.send(true);
        },
        DRAIN_TIMEOUT,
        header_read_timeout,
    )
    .await;
    // The timers and the other listeners stop with the main one; wait for each, so none of
    // them still holds the state when this returns.
    for (what, task) in tasks {
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!(error = %e, "{what} failed"),
            Err(e) => tracing::warn!(error = %e, "{what} panicked"),
        }
    }
    // Give checkpoints still queued for `[audit.sink]`, and approval and revocation notices
    // still queued, one shared moment to leave the host: the three queues stop side by side,
    // each by the same deadline, so the wait is one grace (plus at most one request already
    // in flight, cut by its own timeout), not one per queue.
    let deadline = std::time::Instant::now() + SINK_SHUTDOWN_GRACE;
    let mut stopping = Vec::new();
    if state.checkpoint_sink.is_some() {
        let s = state.clone();
        stopping.push(tokio::task::spawn_blocking(move || {
            if let Some(sink) = &s.checkpoint_sink {
                sink.shutdown(deadline.saturating_duration_since(std::time::Instant::now()));
            }
        }));
    }
    // Each tenant's notifiers and export sinks, by the same deadline.
    for tenant in state.tenants().all() {
        if tenant.approval_notifier.is_some() {
            let t = tenant.clone();
            stopping.push(tokio::task::spawn_blocking(move || {
                if let Some(n) = &t.approval_notifier {
                    n.shutdown(deadline.saturating_duration_since(std::time::Instant::now()));
                }
            }));
        }
        if tenant.lease_notifier.is_some() {
            let t = tenant.clone();
            stopping.push(tokio::task::spawn_blocking(move || {
                if let Some(n) = &t.lease_notifier {
                    n.shutdown(deadline.saturating_duration_since(std::time::Instant::now()));
                }
            }));
        }
        // `[[audit.export]]`: each sink delivers what was committed before the signal, by the
        // same deadline; what it does not reach goes out from its cursor after the next start.
        if tenant.audit_export.is_some() {
            let t = tenant.clone();
            stopping.push(tokio::task::spawn_blocking(move || {
                if let Some(e) = &t.audit_export {
                    e.shutdown(deadline.saturating_duration_since(std::time::Instant::now()));
                }
            }));
        }
    }
    // The notifiers and export sinks of the tenants other than the default, by the same
    // deadline.
    // A reconcile still running (a reload's, in a request the drain gave up on) starts
    // nothing from here on.
    for workers in state.tenants().close_workers() {
        stopping.push(tokio::task::spawn_blocking(move || {
            workers.shutdown(deadline.saturating_duration_since(std::time::Instant::now()));
        }));
    }
    for task in stopping {
        let _ = task.await;
    }
    // Requests have drained: fold the WAL into the database file before exiting (the SQLite
    // store's flush; the log line names it as before).
    match state.blocking(|s| s.unscoped_audit().flush_storage()).await {
        Ok(Some(done)) if !done.complete() => {
            tracing::warn!(?done, "final WAL checkpoint was incomplete")
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "final WAL checkpoint failed"),
    }
    // A node on Postgres stops renewing the leader lease and gives it up now, so a standby
    // takes over at its next tick, even while a request abandoned at the drain still holds
    // the state (nothing on a single node).
    let s = state.clone();
    if let Err(e) = tokio::task::spawn_blocking(move || s.leadership.shutdown()).await {
        tracing::warn!(error = %e, "stopping the leader lease panicked");
    }
    res
}

/// Serve `app` on `listener` until `shutdown` resolves, then stop accepting connections and
/// wait up to `drain` for in-flight requests before giving up on them. Connections get the
/// default `[limits] header_read_timeout_seconds`
/// ([`config::DEFAULT_HEADER_READ_TIMEOUT_SECONDS`]).
///
/// It never speaks TLS: every connection is plain HTTP, whatever the config says. [`run`] and
/// [`serve`] serve `[server.tls]`. A router that [`router`] or [`build`] made over a state with
/// `[server.tls]` answers every request served here with `500` (empty body, an error logged),
/// so it is never served in cleartext while discovery names `https://` URLs.
///
/// # Errors
///
/// When the server task fails with an I/O error or panics, before or during the drain. A drain
/// that times out is not an error: the requests still running are abandoned (no longer waited
/// for; each connection closes when its request ends).
pub async fn serve_until(
    listener: tokio::net::TcpListener,
    app: Router,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    drain: std::time::Duration,
) -> anyhow::Result<()> {
    let header_read_timeout =
        std::time::Duration::from_secs(config::DEFAULT_HEADER_READ_TIMEOUT_SECONDS);
    serve_until_drained(
        listener,
        app,
        listen::Transport::Plain,
        shutdown,
        drain,
        header_read_timeout,
    )
    .await
    .map(drop)
}

/// [`serve_until`], saying whether every connection was drained (`false`: the drain timed out).
/// Each connection gets `header_read_timeout` ([`listen`]), and speaks as `transport` says.
async fn serve_until_drained(
    listener: tokio::net::TcpListener,
    app: Router,
    transport: listen::Transport,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    drain: std::time::Duration,
    header_read_timeout: std::time::Duration,
) -> anyhow::Result<bool> {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = listen::serve(listener, app, transport, header_read_timeout, async move {
        let _ = rx.await;
    });
    let mut server = tokio::spawn(server);
    tokio::select! {
        res = &mut server => return res.map(|()| true).map_err(Into::into),
        () = shutdown => {}
    }
    tracing::info!(
        drain_seconds = drain.as_secs_f32(),
        "shutdown signal received; draining"
    );
    let _ = tx.send(());
    match tokio::time::timeout(drain, &mut server).await {
        Ok(res) => {
            res?;
            tracing::info!("shutdown complete");
            Ok(true)
        }
        Err(_) => {
            // Wait for the abort, so the server future (and its copy of `app`) is dropped
            // before this returns. Requests still running on their connections are not stopped
            // by it: they end on their own.
            server.abort();
            let _ = server.await;
            tracing::warn!("drain timeout elapsed; abandoning the requests still running");
            Ok(false)
        }
    }
}

/// A copy of this is in every copy of a router [`serve_and_release`] serves: in the router
/// itself, in each connection's service and in each request.
#[derive(Clone)]
struct RouterCopy {
    _held: tokio::sync::mpsc::Sender<()>,
}

/// [`serve_until`], then, after a clean drain, wait until every copy of `app` is gone. axum's
/// drain ends when each connection's task has said it is done, which it says a moment before
/// it drops its copy of the router (and so of the state): this is what makes "drained" mean
/// "dropped". After a timed-out drain the requests still running keep their copies, and this
/// does not wait for them.
async fn serve_and_release(
    listener: tokio::net::TcpListener,
    app: Router,
    transport: listen::Transport,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    drain: std::time::Duration,
    header_read_timeout: std::time::Duration,
) -> anyhow::Result<()> {
    let (copy, mut copies) = tokio::sync::mpsc::channel::<()>(1);
    let app = app.layer(axum::Extension(RouterCopy { _held: copy }));
    if serve_until_drained(
        listener,
        app,
        transport,
        shutdown,
        drain,
        header_read_timeout,
    )
    .await?
    {
        // Nothing is sent: `recv` answers `None` once the last sender, so the last copy, is gone.
        if tokio::time::timeout(drain, copies.recv()).await.is_err() {
            tracing::warn!("a copy of the router outlived the drain");
        }
    }
    Ok(())
}

/// Resolves on SIGINT (Ctrl-C) or, on Unix, SIGTERM (what `docker stop` and Kubernetes send).
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => tracing::info!("received SIGINT"),
                    _ = term.recv() => tracing::info!("received SIGTERM"),
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot install SIGTERM handler; SIGINT only");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;
    use std::time::{Duration, Instant};

    async fn slow() -> &'static str {
        tokio::time::sleep(Duration::from_millis(300)).await;
        "done"
    }

    async fn forever() -> &'static str {
        tokio::time::sleep(Duration::from_secs(60)).await;
        "never"
    }

    async fn start(
        drain: Duration,
    ) -> (
        String,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<anyhow::Result<()>>,
    ) {
        let app = Router::new()
            .route("/slow", get(slow))
            .route("/forever", get(forever));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(serve_until(
            listener,
            app,
            async move {
                let _ = rx.await;
            },
            drain,
        ));
        (base, tx, task)
    }

    #[tokio::test]
    async fn in_flight_request_finishes_during_drain() {
        let (base, stop, task) = start(Duration::from_secs(5)).await;
        let url = format!("{base}/slow");
        let req = tokio::spawn(async move {
            attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
                .build()
                .unwrap()
                .get(url)
                .send()
                .await
                .unwrap()
                .text()
                .await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.send(()).unwrap();
        assert_eq!(req.await.unwrap().unwrap(), "done");
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stuck_request_is_cut_off_after_drain_timeout() {
        let (base, stop, task) = start(Duration::from_millis(300)).await;
        let url = format!("{base}/forever");
        let req = tokio::spawn(async move {
            attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
                .build()
                .unwrap()
                .get(url)
                .send()
                .await
                .map(|_| ())
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let t = Instant::now();
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
        assert!(t.elapsed() < Duration::from_secs(5));
        req.abort();
    }

    /// A server on `dir`'s SQLite file with everything `run` starts next to the main listener:
    /// the checkpoint timer, lease maintenance, the metrics listener and the admin console.
    fn everything_on(dir: &std::path::Path) -> Config {
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = dir.join("audit.sqlite").to_string_lossy().into_owned();
        cfg.audit.checkpoint_interval_seconds = 1;
        cfg.leases.maintenance_interval_seconds = 1;
        cfg.admin.token = Some("restart-test-admin".into());
        cfg.metrics.enabled = true;
        cfg.metrics.listen = "127.0.0.1:0".parse().unwrap();
        cfg.admin_ui.enabled = true;
        cfg.admin_ui.listen = "127.0.0.1:0".parse().unwrap();
        cfg
    }

    /// A free loopback port, for a listener `run` binds itself (`[admin] listen`).
    ///
    /// The port is released before `run` binds it, so it must be one no other test can be given
    /// in between. A `127.0.0.1:0` bind takes its port from the system's ephemeral range, and
    /// the tests in this binary run in parallel and bind that way all the time: one of them
    /// could get the port just released, and the request meant for this server would reach
    /// that one. So the port comes from below the ephemeral range, and a counter keeps two
    /// calls in this process apart.
    pub(crate) fn free_port() -> std::net::SocketAddr {
        use std::sync::atomic::{AtomicU16, Ordering};
        const FIRST: u16 = 20_000;
        const COUNT: u16 = 12_000;
        static NEXT: AtomicU16 = AtomicU16::new(0);
        // Start at a different place in each process, so two test binaries do not walk the same ports.
        // The odd factor spreads neighbouring process ids apart.
        let start =
            u16::try_from(u64::from(std::process::id()) * 7919 % u64::from(COUNT)).unwrap_or(0);
        for _ in 0..COUNT {
            let step = NEXT.fetch_add(1, Ordering::Relaxed) % COUNT;
            let port = FIRST + (start + step) % COUNT;
            if let Ok(l) = std::net::TcpListener::bind(("127.0.0.1", port)) {
                return l.local_addr().unwrap();
            }
        }
        panic!(
            "no free loopback port between {FIRST} and {}",
            FIRST + COUNT - 1
        );
    }

    /// Stop a server through `run` and start the next one on the same file at once, again and
    /// again: once `run` has returned and the caller has dropped its state, nothing holds the
    /// single-writer fence, so the next start never meets it. Nothing waits in between, not
    /// even a yield to the scheduler. Each server is used first (a request that reads the database, over a
    /// connection the client keeps open across the stop), so a connection task holds a copy
    /// of the router when the stop begins. With `own_admin_listener`, `[admin] listen` is set
    /// too and that request goes to the admin listener, so it is that listener's connection
    /// that holds a copy (S-1); the main listener is used as well, for `/readyz`.
    async fn stop_and_restart_in_a_loop(own_admin_listener: bool) {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = everything_on(dir.path());
        if own_admin_listener {
            cfg.admin.listen = Some(free_port());
        }
        let client = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
            .build()
            .unwrap();
        let (mut app, mut state) = build(&cfg).unwrap();
        assert!(state.store_fence().is_some());
        for round in 0..20 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let main = listener.local_addr().unwrap();
            let url = format!(
                "http://{}/admin/audit/verify",
                cfg.admin.listen.unwrap_or(main)
            );
            let ready = format!("http://{main}/readyz");
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let released = state.released();
            // `run` is polled in this task, not spawned: the restart below follows its return
            // without a turn of the scheduler in between, so a task it left behind (aborted but
            // not yet dropped, or a connection still closing) would still hold the state.
            let serving = run(&cfg, state.clone(), app, listener, async move {
                let _ = stopped.await;
            });
            let using = async {
                // The admin listener is bound inside `run`: wait until it answers.
                let mut tries = 0;
                let resp = loop {
                    match client
                        .get(&url)
                        .bearer_auth("restart-test-admin")
                        .send()
                        .await
                    {
                        Ok(resp) => break resp,
                        Err(_) if tries < 200 => {
                            tries += 1;
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        Err(e) => panic!("round {round}: {e}"),
                    }
                };
                assert!(
                    resp.status().is_success(),
                    "round {round}: {}",
                    resp.status()
                );
                // Ready, except for the DPoP restart fence: a restart this quick fences
                // proofs for some seconds, and `/readyz` says so (`crate::dpop`).
                let resp = client.get(&ready).send().await.unwrap();
                let status = resp.status();
                let body: serde_json::Value = resp.json().await.unwrap();
                let fenced = round > 0 && body["checks"]["dpop_restart_fence"] == "fenced";
                assert!(
                    status.is_success() || fenced,
                    "round {round}: {status} {body}"
                );
                for check in ["audit", "audit_append", "leases"] {
                    assert_eq!(body["checks"][check], "ok", "round {round}: {body}");
                }
                stop.send(()).unwrap();
            };
            let (res, ()) = tokio::join!(serving, using);
            res.unwrap();
            drop(state);
            (app, state) = build(&cfg).unwrap_or_else(|e| {
                panic!("round {round}: the stopped server still holds the database: {e:#}")
            });
            // The state was dropped just now, so this is already resolved.
            tokio::time::timeout(Duration::from_secs(1), released)
                .await
                .expect("released resolves once the state is dropped");
        }
    }

    #[tokio::test]
    async fn a_server_stopped_by_run_can_be_restarted_on_its_file_at_once() {
        stop_and_restart_in_a_loop(false).await;
    }

    /// The same on a multi-threaded runtime, where the connection tasks, the timers and the
    /// other listeners run on other workers than `run` itself.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_server_stopped_by_run_can_be_restarted_at_once_on_many_threads() {
        stop_and_restart_in_a_loop(false).await;
    }

    /// S-1: with `[admin] listen`, the admin listener goes through the same stop and drain,
    /// so the fence is released as soon as `run` returns.
    #[tokio::test]
    async fn a_server_with_an_admin_listener_can_be_restarted_on_its_file_at_once() {
        stop_and_restart_in_a_loop(true).await;
    }

    /// The same on a multi-threaded runtime.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_server_with_an_admin_listener_can_be_restarted_at_once_on_many_threads() {
        stop_and_restart_in_a_loop(true).await;
    }
}

#[cfg(test)]
mod maintenance_tests {
    use super::*;
    use attenuo_audit::LeaseRegistry;
    use attenuo_core::LeaseId;

    /// The leader-only jobs (checkpoint timer, lease maintenance, automatic prune, what the
    /// checkpoint sink is owed) run nothing
    /// on a node that does not serve, however many periods pass, and each runs at once when it
    /// takes over, then stops again when it steps down.
    #[tokio::test(start_paused = true)]
    async fn the_leader_only_jobs_are_quiet_on_a_standby_and_run_after_a_takeover() {
        use cluster::Job;
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = ":memory:".into();
        let state = Arc::new(
            AppState::from_config_with_leadership(
                &cfg,
                attenuo_core::clock::system_clock(),
                cluster::Leadership::manual(None),
            )
            .unwrap(),
        );
        let period = std::time::Duration::from_secs(60);
        let longest = period
            .max(state.lease_maintenance.interval)
            .max(state.retention.interval());
        let tasks = [
            tokio::spawn(checkpoint_ticks(
                state.clone(),
                period,
                std::future::pending(),
            )),
            tokio::spawn(maintenance_ticks(state.clone(), std::future::pending())),
            tokio::spawn(auto_prune::auto_prune_ticks(
                state.clone(),
                std::future::pending(),
            )),
            tokio::spawn(sink::owed::owed_ticks(
                state.clone(),
                sink::owed::Pace::default(),
                std::future::pending(),
            )),
        ];
        let jobs = [
            Job::Checkpoint,
            Job::LeaseMaintenance,
            Job::AutoPrune,
            Job::SinkOwed,
        ];
        let counters = state.leadership.counters();
        let runs = || jobs.map(|j| counters.job_runs(j));
        // Ten of the longest periods on a standby: nothing ran.
        tokio::time::sleep(longest * 10).await;
        assert_eq!(runs(), [0, 0, 0, 0]);
        // A takeover: each job runs at once, without waiting a period.
        let at = tokio::time::Instant::now();
        state.leadership.set_serving(Some(1));
        // Time stands still here (it is paused), so the bound is a count of yields: far more
        // than the few each job needs, and a job that never runs fails instead of hanging.
        let mut yields = 0;
        while runs().contains(&0) {
            yields += 1;
            assert!(yields < 100_000, "a job never ran: {:?}", runs());
            tokio::task::yield_now().await;
            assert_eq!(
                tokio::time::Instant::now(),
                at,
                "a job waited: {:?}",
                runs()
            );
        }
        // Stepped down: quiet again.
        state.leadership.set_serving(None);
        tokio::task::yield_now().await;
        let after = runs();
        tokio::time::sleep(longest * 10).await;
        assert_eq!(runs(), after);
        for t in tasks {
            t.abort();
        }
    }

    /// The checkpoint timer signs the head of each tenant's chain that moved, not only the
    /// default chain's (ADR-0039 section 6, point 7), each with the chain's own key (plan PR
    /// 7), and nothing for a chain that did not move or has no key.
    #[test]
    fn the_checkpoint_timer_signs_the_heads_of_the_tenant_chains_too() {
        use attenuo_audit::ChainOptions;
        use attenuo_core::{
            AgentId, Capability, CapabilitySet, Decision, DecisionRecord, DelegationChain,
            OriginatingUser, TenantId, ToolCall,
        };
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = ":memory:".into();
        cfg.audit.checkpoint_every = 1000;
        let state = AppState::from_config(&cfg).unwrap();
        let now = time::OffsetDateTime::now_utc();
        let chain = DelegationChain::root(
            OriginatingUser {
                subject: "alice".into(),
                issuer: "idp".into(),
                authenticated_at: now,
                attributes: Default::default(),
            },
            AgentId::new("planner"),
            CapabilitySet::from_iter([Capability::new("github", "read_file")]),
            now,
            time::Duration::hours(1),
            LeaseId::new("l1"),
        )
        .unwrap();
        let record = || {
            let call = ToolCall::new("github", "read_file", serde_json::json!({}));
            DecisionRecord::new(now, Decision::Allow, "ok", &chain, &call, Vec::new())
        };
        let log = state.unscoped_audit();
        let (a, b) = (
            TenantId::parse("acme").unwrap(),
            TenantId::parse("beta").unwrap(),
        );
        let opts = ChainOptions {
            slack: false,
            synced: false,
        };
        // A's chain under its own key (plan PR 7); C's has none, and is not signed at all
        // (the server requires own keys), without holding up A's.
        let own = attenuo_token::Issuer::generate(crate::state::issuer_config(&cfg).unwrap());
        log.chain_set_signer(&a, Some(own.detached_signer()))
            .unwrap();
        let c = TenantId::parse("gamma").unwrap();
        log.append(record()).unwrap();
        log.chain_append(&a, record(), opts).unwrap();
        log.chain_append(&a, record(), opts).unwrap();
        log.chain_append(&c, record(), opts).unwrap();
        let (default, tenants) = checkpoint_tick(&state);
        assert_eq!(default.unwrap().unwrap().seq, 1);
        assert_eq!(tenants.unwrap(), 1);
        let signed = log.chain_checkpoints_between(&a, 0, u64::MAX).unwrap();
        assert_eq!(signed.iter().map(|c| c.seq).collect::<Vec<_>>(), [2]);
        assert_eq!(signed[0].kid, own.key_id());
        assert!(log
            .chain_checkpoints_between(&c, 0, u64::MAX)
            .unwrap()
            .is_empty());
        assert!(log
            .chain_checkpoints_between(&b, 0, u64::MAX)
            .unwrap()
            .is_empty());
        // Nothing moved: nothing signed.
        let (default, tenants) = checkpoint_tick(&state);
        assert!(default.unwrap().is_none());
        assert_eq!(tenants.unwrap(), 0);
    }

    /// A server on an in-memory store with a lease retention of 1 s, the given
    /// `[leases] maintenance_batch_rows` and `maintenance_max_passes`, and 30 single-lease
    /// runs that expired an hour ago (so all of them are prunable).
    fn state_with_ended_runs(batch_rows: u64, max_passes: u64) -> Arc<AppState> {
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = ":memory:".into();
        cfg.leases.retention_seconds = 1;
        cfg.leases.maintenance_batch_rows = batch_rows;
        cfg.leases.maintenance_max_passes = max_passes;
        let state = AppState::from_config(&cfg).unwrap();
        assert_eq!(
            state.lease_maintenance.batch_rows,
            usize::try_from(batch_rows).unwrap()
        );
        assert_eq!(
            state.lease_maintenance.max_passes,
            usize::try_from(max_passes).unwrap()
        );
        let expired = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
        for n in 0..30 {
            let id = LeaseId::new(format!("run{n:02}"));
            state
                .tenants()
                .default_tenant()
                .stores
                .leases
                .register(&id, None, expired)
                .unwrap();
        }
        Arc::new(state)
    }

    /// Runs of `prune_lease_registry` until one deletes nothing; returns what each deleted.
    async fn runs_until_clean(state: &Arc<AppState>) -> Vec<u64> {
        let mut runs = Vec::new();
        loop {
            let n = prune_lease_registry(state).await;
            if n == 0 {
                return runs;
            }
            runs.push(n);
            assert!(runs.len() < 100, "pruning does not finish: {runs:?}");
        }
    }

    /// `maintenance_batch_rows` sets the size of a pass and `maintenance_max_passes` how many
    /// one run makes: with one pass per run, a batch of 7 needs at least five runs (passes)
    /// for the 30 ended runs and never deletes more than 7 in one, where a batch of 1,000
    /// deletes them all in one; with 100 passes per run, the batch of 7 is done in one run
    /// again. What gets pruned is the same either way.
    #[tokio::test]
    async fn a_smaller_maintenance_batch_takes_more_passes() {
        let small = runs_until_clean(&state_with_ended_runs(7, 1)).await;
        assert!(small.len() >= 5, "{small:?}");
        assert!(small.iter().all(|&n| n <= 7), "{small:?}");
        assert_eq!(small.iter().sum::<u64>(), 30);

        assert_eq!(
            runs_until_clean(&state_with_ended_runs(1_000, 1)).await,
            [30]
        );
        assert_eq!(runs_until_clean(&state_with_ended_runs(7, 100)).await, [30]);

        let two = runs_until_clean(&state_with_ended_runs(7, 2)).await;
        assert!(two.iter().all(|&n| n <= 14), "{two:?}");
        assert!(
            two.len() >= 3 && two.len() < small.len(),
            "{two:?} vs {small:?}"
        );
        assert_eq!(two.iter().sum::<u64>(), 30);
    }

    /// `[leases]` maintenance settings out of range stop the server from starting.
    #[test]
    fn out_of_range_maintenance_settings_refuse_to_start() {
        for (key, value) in [
            ("maintenance_interval_seconds", 0),
            ("maintenance_batch_rows", 0),
            ("maintenance_batch_rows", 100_001),
            ("maintenance_max_passes", 0),
            ("maintenance_max_passes", 10_001),
        ] {
            let mut cfg = Config::from_toml(&format!("[leases]\n{key} = {value}\n")).unwrap();
            cfg.audit.sqlite_path = ":memory:".into();
            let err = AppState::from_config(&cfg).err().expect(key).to_string();
            assert!(err.starts_with(&format!("[leases] {key} must be")), "{err}");
        }
    }
}

/// Makes a FIFO at `path`, readable and writable by its owner only, for the tests that prove
/// an open refuses one without blocking. It runs the system's `mkfifo`, present on Linux and
/// macOS alike: `rustix` has no `mknodat` or `mkfifoat` on Apple targets, and this crate
/// denies `unsafe`, which a direct `libc::mkfifo` call would need.
#[cfg(all(test, unix))]
pub(crate) fn test_mkfifo(path: &std::path::Path) {
    let status = std::process::Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(path)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo {}: {status}", path.display());
}

/// Ends every read that waits on the FIFO at `path`: a writer that comes and goes is the end of
/// the file. On macOS one such writer can leave readers waiting in their `read`, so writers come
/// until none finds a reader, which the open says (`ENXIO`). It gives up after 20 s, so that a
/// test that failed still says why. It returns at once when `path` is no FIFO (a test has put the
/// file back), and changes nothing there.
///
/// A test whose read of a FIFO may be left behind calls this before it ends, also when it fails:
/// its runtime waits for the thread of that read.
#[cfg(all(test, unix))]
pub(crate) fn test_end_fifo_reads(path: &std::path::Path) {
    use std::os::unix::fs::{FileTypeExt as _, OpenOptionsExt as _};
    let mut writer = std::fs::OpenOptions::new();
    writer
        .write(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed());
    let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while let Ok(file) = writer.open(path) {
        let fifo = file.metadata().is_ok_and(|m| m.file_type().is_fifo());
        drop(file);
        if !fifo || std::time::Instant::now() >= end {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}
