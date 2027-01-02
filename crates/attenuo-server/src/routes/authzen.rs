//! `POST /access/v1/evaluation`: OpenID AuthZEN evaluation, served by the same [`Pipeline`]
//! as the proxy.
//!
//! Where the chain comes from:
//!
//! - **Default: the bearer.** The request must carry `Authorization: Bearer <delegation
//!   token>`. The token is verified and its chain is used. If the body also carries
//!   `subject.properties.chain`, it must equal the token's chain. An empty `subject.id` is
//!   filled with the chain's current agent. Without a bearer the answer is 401. A token
//!   bound to a key (`cnf.jkt`) goes as `Authorization: DPoP <token>` with a DPoP proof for
//!   this request ([`crate::dpop`]), made once per HTTP request (a batch's entries share it).
//! - **Opt-in: an unsigned body chain from an authenticated PEP.** Only with
//!   `[authzen] allow_unsigned_chain = true`. The caller must authenticate as a `[[peps]]` entry
//!   (HTTP Basic, or `pep_id` and `pep_secret` in the body; 401 `invalid_client` otherwise), and
//!   `subject.properties.chain` is then checked structurally (`validate_at`) and hop by hop
//!   against what this server issued: each hop's lease must carry a binding equal to the digest
//!   of the chain up to that hop (`LeaseRegistry::bind`), the comparison the pipeline makes for
//!   the chain of a token too ([`Pipeline::check_leases`]). A chain that does not match (a forged
//!   user, widened attributes, a lease reused on another hop) is refused with 403
//!   `chain_not_issued` *before* any audit record is written, so it cannot put records in a
//!   victim's name. Lease ids alone are not secret (they are in every token), which is why they
//!   are not enough (SR-08).
//!
//! **Approval tokens.** A request may carry a signed approval token (output labelling,
//! ADR-0009) in `context.approval_token`, as the proxy's `params._meta["dev.attenuo/approval"]`
//! carries it. It is checked against the evaluated call exactly as at the proxy, with the
//! bearer's `cnf` (`jkt` or `x5t#S256`) as the hop's binding when the request proved it.
//! A refused token answers `decision: false` with reason `approval_invalid`.
//!
//! **Approvals and the unsigned chain (ADR-0027).** An approval records the DPoP key or TLS
//! client certificate the request that asked for it proved, and only a request that proves the
//! same consumes it, with a token or by identical retry. A PEP's unsigned body chain proves
//! neither. So the PEP consumes the approvals it asked for itself, and those of hops with
//! unbound tokens. The approval of a DPoP-bound or certificate-bound hop is denied to it with
//! `approval_invalid`, and stays granted for the hop. Nor can the PEP open an approval for such
//! a hop (ADR-0033): the lease store records each token's `cnf` thumbprint at issue, and a call
//! the policy gates is denied `approval_holder_required` when the hop's token is bound, or when
//! its lease predates that record, so the hop's own approval has no unbound twin. The PEP is
//! otherwise trusted for the decisions of every chain the server issued.
//!
//! The response is the AuthZEN `{decision, context}` with `context.reason`,
//! `context.policy_ids`, `context.diagnostics` and `context.decision_id` (the audit record),
//! and `context.policy_source: "platform"` only when the platform guard denied the call.
//! `context.diagnostics` (effective capabilities, lease ids, Cedar errors) is empty unless
//! `[authzen] diagnostics` allows the caller: by default only a caller that authenticated as a
//! `[[peps]]` entry gets it. With a bearer token, a PEP authenticates with `pep_id` and
//! `pep_secret` in the body (SR-17).
//!
//! [`Pipeline`]: crate::authz::Pipeline
//! [`Pipeline::check_leases`]: crate::authz::Pipeline::check_leases

use std::sync::Arc;

use attenuo_audit::LeaseRegistry;
use attenuo_core::{DelegationChain, TenantId, ToolCall};
use attenuo_policy::authzen::{self, EvaluationRequest, EvaluationResponse};
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};

use super::extract::unknown_caller;
use super::parse_json;
use crate::authz::{stop_replaced, stop_replaced_kept, KeptCall, TENANT_CHANGED};
use crate::body_rooms::Caller;
use crate::client_cert::ClientCertificate;
use crate::clientauth;
use crate::error::{ApiError, REASON_INVALID_TOKEN, REASON_MISSING_TOKEN};
use crate::state::AppState;
use crate::tenant::{RoutedTenant, TenantCtx, TenantState};

const EVALUATION_PATH: &str = "/access/v1/evaluation";
const EVALUATIONS_PATH: &str = "/access/v1/evaluations";

/// Error code when a body chain does not match what this server issued: the reason a token whose
/// chain does not is denied with.
pub const CHAIN_NOT_ISSUED: &str = crate::authz::REASON_CHAIN_NOT_ISSUED;
/// `code` of a PEP's unsigned body chain that does not validate (an expired hop, a widening,
/// too deep): sent with `error` `invalid_request`.
pub const INVALID_CHAIN: &str = "invalid_chain";
/// `code` of an evaluation whose members that name the server or the tool disagree
/// ([`authzen::name_mismatch`]): sent with `error` `invalid_request`.
pub const AUTHZEN_NAME_MISMATCH: &str = "authzen_name_mismatch";

/// The chain and the call of `req` ([`authzen::to_chain_and_call`]), refusing first a request
/// whose members that name the server or the tool disagree, with its own code.
///
/// # Errors
///
/// 400 `invalid_request` with code [`AUTHZEN_NAME_MISMATCH`], or with no other code for the
/// other refusals of [`authzen::to_chain_and_call`].
pub(crate) fn chain_and_call(
    req: &EvaluationRequest,
) -> Result<(DelegationChain, ToolCall), ApiError> {
    if let Some(why) = authzen::name_mismatch(req) {
        return Err(
            ApiError::bad_request("invalid_request", format!("authzen: {why}"))
                .with_code(AUTHZEN_NAME_MISMATCH),
        );
    }
    authzen::to_chain_and_call(req)
        .map_err(|e| ApiError::bad_request("invalid_request", e.to_string()))
}

// The `Err` is a full response, built once per refused request; boxing it buys nothing.
/// `POST /access/v1/evaluation`: decide one AuthZEN request through the pipeline (see the
/// module docs for where the chain comes from). A refusal is returned as a full response.
///
/// # Errors
///
/// A full error response (with a `WWW-Authenticate` challenge on a 401): 400 `invalid_request` for
/// a body that is not an AuthZEN request, a body chain that differs from the token's or fails
/// `validate_at`, or a non-string `context.approval_token`; 401 for a missing, invalid or expired
/// bearer, a missing or bad DPoP proof, or, with an unsigned body chain, a PEP that does not
/// authenticate (`invalid_client`); 403 `chain_not_issued` for a body chain this server did not
/// issue. A policy or lease refusal is not an error but `decision: false`.
#[allow(clippy::result_large_err)]
pub async fn evaluation(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    req: Request,
) -> Result<Json<EvaluationResponse>, Response> {
    // Token checks, lease lookups and the audit append all touch SQLite; keep them off the
    // async workers.
    in_two_steps(
        state,
        tenant,
        req,
        Route {
            path: EVALUATION_PATH,
            batch: false,
            check_tenant: false,
        },
        read_evaluation,
        evaluate,
    )
    .await
}

/// The TLS client certificate of the request's connection, which only the accept loop sets
/// ([`crate::listen`]).
fn cert(extensions: &axum::http::Extensions) -> Option<ClientCertificate> {
    extensions.get::<ClientCertificate>().cloned()
}

/// What is different between the AuthZEN routes before the decision.
struct Route {
    /// The path, for the DPoP proof of the bearer.
    path: &'static str,
    /// Whether the body can hold `evaluations`.
    batch: bool,
    /// Whether a tenant that was reloaded while the body was read is answered here
    /// ([`crate::tenancy::require_in_force`]), and not by the decision.
    check_tenant: bool,
}

/// The first step of an AuthZEN request: what it read of the body.
type FirstStep<P> = fn(&AppState, &Bytes) -> Result<P, ApiError>;
/// The second step: the PEP's authentication and the decision.
type SecondStep<P, R> = fn(
    &AppState,
    &TenantState,
    &HeaderMap,
    P,
    Option<Bearer>,
    &PepKeys,
    &Asker,
) -> Result<R, ApiError>;

/// Whether somebody still waits for the answer of a request, for a second step that decides
/// more than once: the request is dropped when its client goes away or its time is up, and its
/// blocking work is not.
struct Asker(std::sync::Weak<()>);

impl Asker {
    fn has_gone(&self) -> bool {
        self.0.strong_count() == 0
    }
}

/// Run an AuthZEN request on the blocking pool, in steps around what is async.
///
/// The bearer is checked first, before any of the body is read. A request with a bad bearer, or
/// with none while `[authzen] allow_unsigned_chain` is off, gets its `401` then: nobody looks at
/// its body (a short one is thrown away, [`super::extract::read_off`]), and it makes no fetch.
/// With a bearer, a long body takes its room as the run's ([`crate::body_rooms`]). With an
/// unsigned chain the PEP's credentials can be in the body, so it is read as one of a caller not
/// known yet.
///
/// Then `first` parses the body, the keys of the PEP that the request's assertion names are
/// fetched ([`PepKeys::fetch`]), and `second` authenticates the PEP and decides.
// The `Err` is a full response, built once per refused request; boxing it buys nothing.
#[allow(clippy::result_large_err)]
async fn in_two_steps<P, R>(
    state: Arc<AppState>,
    tenant: TenantCtx,
    req: Request,
    route: Route,
    first: FirstStep<P>,
    second: SecondStep<P, R>,
) -> Result<Json<R>, Response>
where
    P: Send + 'static,
    R: Send + 'static,
{
    let refused = |e: ApiError| with_challenge(e.into_response());
    let (parts, body) = req.into_parts();
    let (headers, cert) = (parts.headers, cert(&parts.extensions));
    let (h, c, t) = (headers.clone(), cert.clone(), tenant.clone());
    let bearer = state
        .blocking(move |s| {
            let bearer = bearer_auth(s, &t, &h, c.as_ref(), route.path)?;
            caller_may_authenticate(s, bearer.as_ref())?;
            Ok(bearer)
        })
        .await;
    let bearer = match bearer {
        Ok(bearer) => bearer,
        Err(e) => {
            super::extract::read_off(&headers, body).await;
            return Err(refused(e));
        }
    };
    let caller = match &bearer {
        Some(b) => Caller::Known {
            run: attenuo_core::chain_id_of(&b.chain).unwrap_or_default(),
            agent: b.chain.current_agent().map(|a| a.0.clone()),
        },
        None => unknown_caller(&parts.extensions),
    };
    let body = super::extract::read(&state, &headers, &parts.extensions, body, &caller)
        .await
        .map_err(refused)?;
    if route.check_tenant {
        if let Some(RoutedTenant(tenant)) = parts.extensions.get::<RoutedTenant>() {
            crate::tenancy::require_in_force(&state, tenant).map_err(refused)?;
        }
    }
    let b = body.clone();
    let prepared = state
        .blocking(move |s| first(s, &b))
        .await
        .map_err(refused)?;
    // Between the bearer check and the decision there are the read of the body, as long as it
    // may take to arrive, and there can be a key fetch for an assertion and, for a certificate
    // in a key set, up to `clientauth::MAX_CERTIFICATE_LOOKUPS` lookups (each at most 5
    // seconds). That is safe: the bearer's signature and expiry were checked before, and the
    // decision in `second` looks up the chain's leases and their expiry again, as of its own
    // time (a lease never outlives its token).
    let peps = PepKeys::fetch(&state, &tenant, &headers, &body, route.batch, cert).await;
    // Dropped with this future.
    let waits = Arc::new(());
    let asker = Asker(Arc::downgrade(&waits));
    state
        .blocking(move |s| second(s, &tenant, &headers, prepared, bearer, &peps, &asker))
        .await
        .map(Json)
        .map_err(refused)
}

/// Without a bearer, only a PEP with an unsigned chain may call, under `[authzen]
/// allow_unsigned_chain`: refused before its body is read otherwise. The
/// refusal is the one [`admit`] gives.
fn caller_may_authenticate(state: &AppState, bearer: Option<&Bearer>) -> Result<(), ApiError> {
    if bearer.is_none() && !state.authzen_allow_unsigned_chain {
        return Err(missing_bearer());
    }
    Ok(())
}

fn missing_bearer() -> ApiError {
    ApiError::unauthorized(
        REASON_MISSING_TOKEN,
        "a delegation token is required: send `Authorization: Bearer <token>` \
         ([authzen] allow_unsigned_chain is off)",
    )
}

/// `POST /access/v1/evaluations`: the AuthZEN "boxcar" form. Top-level `subject`, `action`,
/// `resource` and `context` are defaults; each entry of `evaluations` may replace any of them.
/// Every entry that is decided is decided and audited exactly like a single evaluation, in order.
/// When the caller has gone away, or the request's time is up, the entry that is being decided is
/// the last one.
///
/// At most `[authzen] max_batch` entries. Without
/// `evaluations` (absent or an empty array) the request is a single evaluation and gets a
/// single `{decision, context}` answer (AuthZEN 1.0 section 7.1). `options.evaluations_semantic`
/// (section 7.1.2.1) is `execute_all` (default), `deny_on_first_deny` or
/// `permit_on_first_permit`; the last two decide in order and stop after the first deny (a
/// failed entry counts) or permit, answering only the entries decided so far.
///
/// # Errors
///
/// As [`evaluation`], for the request as a whole: 400 `invalid_request` when the body is not a JSON
/// object, `evaluations` is not an array or `options.evaluations_semantic` is unknown, 400
/// `batch_too_large` beyond `[authzen] max_batch`, and the 401 and 403 of authentication, which
/// refuse the whole batch. Any other failure of one entry is that entry's `decision: false` with
/// `context.error`.
// The `Err` is a full response, built once per refused request; boxing it buys nothing.
#[allow(clippy::result_large_err)]
pub async fn evaluations(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    req: Request,
) -> Result<Json<Value>, Response> {
    in_two_steps(
        state,
        tenant,
        req,
        Route {
            path: EVALUATIONS_PATH,
            batch: true,
            check_tenant: false,
        },
        read_batch,
        evaluate_batch,
    )
    .await
}

/// What [`read_batch`] read from a batch request: the body without `evaluations` and
/// `options`, the entries, and the semantic (`None` for a request without entries, which is a
/// single evaluation).
struct Batch {
    raw: Value,
    items: Vec<Value>,
    semantic: Option<Semantic>,
}

/// Error code when a batch carries more evaluations than `[authzen] max_batch`.
pub const BATCH_TOO_LARGE: &str = "batch_too_large";

/// The first step of a batch: parse it, and check its size and semantic.
fn read_batch(state: &AppState, body: &Bytes) -> Result<Batch, ApiError> {
    let mut raw: Value = parse_json(body)?;
    let Some(obj) = raw.as_object_mut() else {
        return Err(ApiError::bad_request(
            "invalid_request",
            "expected a JSON object",
        ));
    };
    let items = match obj.remove("evaluations") {
        Some(Value::Array(items)) => items,
        None => Vec::new(),
        Some(_) => {
            return Err(ApiError::bad_request(
                "invalid_request",
                "`evaluations` must be an array",
            ))
        }
    };
    if items.is_empty() {
        // AuthZEN 1.0 section 7.1: without `evaluations` (absent or empty) the request behaves
        // as a single Access Evaluation request, and so does its answer.
        obj.remove("options");
        return Ok(Batch {
            raw,
            items,
            semantic: None,
        });
    }
    // Refuse before any evaluation runs, so an oversized batch writes nothing to the audit log.
    if items.len() > state.authzen_max_batch {
        return Err(ApiError::bad_request(
            BATCH_TOO_LARGE,
            format!(
                "{} evaluations exceed [authzen] max_batch = {}",
                items.len(),
                state.authzen_max_batch
            ),
        ));
    }
    let semantic = Semantic::from_options(obj.get("options"))?;
    obj.remove("options");
    Ok(Batch {
        raw,
        items,
        semantic: Some(semantic),
    })
}

fn evaluate_batch(
    state: &AppState,
    tenant: &TenantState,
    headers: &HeaderMap,
    batch: Batch,
    bearer: Option<Bearer>,
    peps: &PepKeys,
    asker: &Asker,
) -> Result<Value, ApiError> {
    // One snapshot of `[[peps]]` for the whole request: a reload during a batch does not admit
    // the PEP for some entries and refuse it for others.
    let clients = &peps.clients;
    let Batch {
        mut raw,
        items,
        semantic,
    } = batch;
    let Some(semantic) = semantic else {
        let pep = pep_assertion(
            state,
            tenant.id(),
            &clients.peps,
            &peps.fetched,
            &peps.cert,
            headers,
            &mut raw,
        )?;
        let r = evaluate_value(
            state,
            tenant,
            &clients.peps,
            headers,
            &peps.cert,
            bearer.as_ref(),
            pep.as_deref(),
            raw,
        )?;
        return serde_json::to_value(r).map_err(ApiError::internal);
    };
    // A PEP's client assertion authenticates the whole request once, like the bearer: its
    // `jti` can be used only once, so the entries cannot each check it.
    let pep = pep_assertion(
        state,
        tenant.id(),
        &clients.peps,
        &peps.fetched,
        &peps.cert,
        headers,
        &mut raw,
    )?;
    let Some(obj) = raw.as_object_mut() else {
        return Err(ApiError::internal("request body is no longer an object"));
    };

    let mut results = Vec::with_capacity(items.len());
    // The allowed entries, by index in `results`, for the re-check before the answer.
    let mut kept: Vec<(usize, KeptAllow)> = Vec::new();
    for item in items {
        // The entries left are not decided, charged or audited. Nobody reads the answer, and it
        // is no error of the server, so it is not logged as one.
        if asker.has_gone() {
            tracing::debug!("the caller of the batch has gone");
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                crate::error::INTERNAL_DETAIL,
            ));
        }
        let Value::Object(item) = item else {
            results.push(item_error(&ApiError::bad_request(
                "invalid_request",
                "each evaluation must be an object",
            )));
            // A failed entry is a deny (section 7.2.1), so `deny_on_first_deny` stops here.
            if semantic.stops_at(false) {
                break;
            }
            continue;
        };
        let mut merged = obj.clone();
        for (k, v) in item {
            merged.insert(k, v);
        }
        let decision = match evaluate_kept(
            state,
            tenant,
            &clients.peps,
            headers,
            &peps.cert,
            bearer.as_ref(),
            pep.as_deref(),
            Value::Object(merged),
        ) {
            Ok((r, allow)) => {
                let decision = r.decision;
                if let Some(a) = allow {
                    let a = a.keep(&kept);
                    kept.push((results.len(), a));
                }
                results.push(serde_json::to_value(r).map_err(ApiError::internal)?);
                decision
            }
            Err(e) if matches!(e.status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) => {
                return Err(e)
            }
            Err(e) => {
                results.push(item_error(&e));
                false
            }
        };
        if semantic.stops_at(decision) {
            break;
        }
    }
    // ADR-0037 section 11: an allowed entry was re-checked when it was decided, but the
    // entries after it took time; check its chain again just before the answer is sent. The
    // last entry's own re-check is already the last check.
    let last = results.len().saturating_sub(1);
    for (i, a) in kept.into_iter().filter(|(i, _)| *i < last) {
        let now = state.clock.now_utc();
        // The tenant's state too: an entry allowed on a state that is no longer in force is
        // answered with its stop, never `true`.
        if !crate::tenancy::in_force(state, tenant) {
            let stop = stop_replaced_kept(&tenant.pipeline, &a.chain, &a.call, now);
            let r = answer(state, a.call.call(), stop, a.pep_authenticated);
            results[i] = serde_json::to_value(r).map_err(ApiError::internal)?;
            continue;
        }
        if let Err(stop) = tenant.pipeline.recheck_kept(&a.chain, &a.call, now) {
            let r = answer(state, a.call.call(), *stop, a.pep_authenticated);
            results[i] = serde_json::to_value(r).map_err(ApiError::internal)?;
        }
    }
    Ok(json!({ "evaluations": results }))
}

/// The path of the Action Search API (AuthZEN 1.0 section 8, default path of section 10.1).
pub const SEARCH_ACTION_PATH: &str = "/access/v1/search/action";

/// The `tool` of the audit record an action search appends (kind `search`, SR-117).
pub const SEARCH_AUDIT_TOOL: &str = "authzen.search";

/// `POST /access/v1/search/action`: the AuthZEN Action Search API. Which actions (tools) the
/// subject may perform on the resource (an MCP server), in the request's context.
///
/// - **Who may call.** Exactly who may call `POST /access/v1/evaluation`, authenticated the same
///   way, by the same code: the agent's delegation token, or a `[[peps]]` entry with an
///   unsigned chain under `[authzen] allow_unsigned_chain`.
/// - **Resource.** The MCP server: `resource.properties.server`, else `resource.id`, which must
///   then hold no `/` (a `<server>/<tool>` id names one tool, not a server). `resource.type`
///   is not checked, as for evaluation. An `action` in the request is ignored (section 8 leaves
///   it out of this request).
/// - **Candidates.** The `[policy] catalog` tools of that server that the chain's capabilities
///   could permit (the proxy's `tools/list` filter), in name order. A tool the catalog does not
///   list is never a result, also under `unknown_tools = "allow"`; a catalogued tool outside the
///   capabilities is not a candidate, so paging does not count the catalog (SR-116).
/// - **Results.** The candidates for which the pipeline would allow the call
///   ([`Pipeline::would_allow`](crate::authz::Pipeline::would_allow)): each result, sent back
///   as the `action` of `POST /access/v1/evaluation` with the same subject, resource and
///   context, is decided `true` while the run's state is unchanged. Each result is `{"name":
///   <tool>, "properties": {"server": <server>}}`. No reason, policy id or diagnostic is
///   returned, so a caller learns no more than evaluating each candidate one at a time would
///   tell it.
/// - **One audit record, no other side effect.** Each answered request appends one record of
///   kind `search` (SR-117): decision `allow`, reason `search_answered`, the chain, `server`
///   the searched server, tool `authzen.search`, the `arguments_digest` an evaluation of the
///   same `context.input` would record, `session_id` and `dpop_bound` as an evaluation sets
///   them, and `search: {evaluated, permitted}`, the counts of this page. Not per candidate,
///   and not a decision: no charge to run limits or usage, no approval taken or requested, no
///   decision metric. If the append fails the search fails (500) and nothing is answered. A
///   request refused before any candidate is evaluated (a 400, 401, 403 or 429) writes no
///   record. An approval-gated tool is not a result. `context.approval_token` is refused (400
///   `approval_token_not_accepted`): an approval token is spent by the one decision it names.
/// - **Rate limit.** `[limits] authzen_search_requests_per_minute` (off by default) counts
///   searches per run, the chain's root lease, once the caller has authenticated and before
///   any candidate is evaluated, in a table apart from `mcp_requests_per_minute`. Over it the
///   answer is 429 `rate_limited` with `Retry-After`, nothing is evaluated and no record is
///   written (SR-117).
/// - **Paging** (section 8.2). At most `[authzen] max_batch` candidates are evaluated per
///   request, the bound of a batch. `page.limit` (1 or more; above `max_batch` it is clamped)
///   is how many candidates one page evaluates, so a page holds at most that many results and
///   may hold fewer, even none, while more remain. `page.next_token` is the token of the next
///   page, or `""` after the last; `page.count` is the number of results in this answer.
///   `page.token` sends it back, with the same `subject`, `resource` and `context`: the token
///   is an opaque position bound to digests of the chain, the server and the `context` it was
///   issued for ([`super::page::SearchBinding`]), and one sent with a request whose chain,
///   server or `context` differs is 400 `invalid_cursor`. `page.limit` may change between
///   pages, and a policy or catalog reload between pages is not detected (8.2 allows repeats
///   or skips then).
///
/// # Errors
///
/// 400 `invalid_request` for a body that is not a JSON object or whose `subject` or `resource`
/// is malformed (as for evaluation); 400 `invalid_page` for a `page` that is not an object, a
/// `page.token` that is not a string or a `page.limit` that is not a positive integer; 400
/// `invalid_cursor` for a `page.token` this route did not issue or issued for another chain,
/// server or `context`; 400 `invalid_search_resource`
/// when the resource names no server; 400 `authzen_name_mismatch` when
/// `resource.properties.server` or `resource.id` is there and not a string, or the two name
/// different servers; 400 `approval_token_not_accepted`; 429 `rate_limited`
/// over `[limits] authzen_search_requests_per_minute`; the 401 and 403 of authentication, as
/// for evaluation; and 500 `server_error` when the search's audit record cannot be appended.
// The `Err` is a full response, built once per refused request; boxing it buys nothing.
#[allow(clippy::result_large_err)]
pub async fn search_action(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    req: Request,
) -> Result<Json<Value>, Response> {
    in_two_steps(
        state,
        tenant,
        req,
        Route {
            path: SEARCH_ACTION_PATH,
            batch: false,
            check_tenant: true,
        },
        read_search,
        search_actions,
    )
    .await
}

/// What [`read_search`] read from a search request: the body, with the server as its
/// `action`, the page and the server.
struct Search {
    raw: Value,
    page: SearchPage,
    server: String,
}

/// The `page` of a search request: where to start in the candidate list (a token not yet
/// checked against the request, or none for the first page) and how many candidates to
/// evaluate.
struct SearchPage {
    token: Option<super::page::SearchCursor>,
    limit: usize,
}

impl SearchPage {
    fn from_request(page: Option<&Value>, max: usize) -> Result<Self, ApiError> {
        let refuse = |detail: &str| {
            ApiError::bad_request("invalid_request", detail).with_code("invalid_page")
        };
        let page = match page {
            None | Some(Value::Null) => {
                return Ok(Self {
                    token: None,
                    limit: max,
                })
            }
            Some(Value::Object(p)) => p,
            Some(_) => return Err(refuse("`page` must be an object")),
        };
        let limit = match page.get("limit") {
            None | Some(Value::Null) => max,
            Some(v) => match v.as_u64() {
                Some(0) | None => {
                    return Err(refuse("`page.limit` must be an integer of at least 1"))
                }
                Some(n) => usize::try_from(n).unwrap_or(usize::MAX).min(max),
            },
        };
        let token = match page.get("token") {
            None | Some(Value::Null) => None,
            Some(Value::String(t)) => Some(t.as_str()),
            Some(_) => return Err(refuse("`page.token` must be a string")),
        };
        // AuthZEN's end-of-results token is the empty string; a client that sends it back is
        // asking for the first page again, which is what leaving it out does.
        let token = token.filter(|t| !t.is_empty());
        // Its shape is checked now, before authentication, as the other members of `page`;
        // whether it belongs to this request once the chain is known (`start`).
        let token = super::page::decode_search("page.token", token)?;
        Ok(Self { token, limit })
    }

    /// The index of the first candidate of this page: 0 without a token, else the token's
    /// position once it is checked to have been issued for `binding`.
    fn start(&self, binding: &super::page::SearchBinding) -> Result<usize, ApiError> {
        match &self.token {
            None => Ok(0),
            Some(t) => Ok(usize::try_from(t.position_for(binding)?).unwrap_or(usize::MAX)),
        }
    }
}

/// The MCP server an action search's `resource` names: `resource.properties.server`, else the
/// whole `resource.id`. Its two members follow the evaluation's rule
/// ([`authzen::name_mismatch`]): each is a string when present (`null` reads as absent), and
/// when both are there, `resource.id` is the server or starts with `<server>/`.
fn search_server(resource: Option<&Value>) -> Result<String, ApiError> {
    let refuse = |detail: &str| {
        ApiError::bad_request("invalid_request", detail).with_code("invalid_search_resource")
    };
    let mismatch = |detail: &str| {
        ApiError::bad_request("invalid_request", format!("authzen: {detail}"))
            .with_code(AUTHZEN_NAME_MISMATCH)
    };
    let Some(resource) = resource.and_then(Value::as_object) else {
        // Missing or not an object: the request is malformed, as at evaluation.
        return Err(ApiError::bad_request(
            "invalid_request",
            "`resource` is required and must be an object",
        ));
    };
    let Ok(from_props) = authzen::name_member(resource.get("properties"), "server") else {
        return Err(mismatch("resource.properties.server is not a string"));
    };
    let id = match resource.get("id") {
        None | Some(Value::Null) => None,
        Some(Value::String(id)) => Some(id.as_str()),
        Some(_) => return Err(mismatch("resource.id is not a string")),
    };
    let server = match (from_props, id) {
        (Some(s), Some(id))
            if !id.is_empty()
                && id != s
                && !id.strip_prefix(s).is_some_and(|rest| rest.starts_with('/')) =>
        {
            return Err(mismatch(
                "resource.id and resource.properties.server name different servers",
            ))
        }
        (Some(s), _) => s,
        (None, Some(id)) if id.contains('/') => {
            return Err(refuse(
                "`resource.id` names one tool (`<server>/<tool>`); name the server in \
                 `resource.properties.server` or as the whole `resource.id`",
            ))
        }
        (None, Some(id)) => id,
        (None, None) => return Err(refuse("`resource` names no MCP server")),
    };
    if server.is_empty() {
        return Err(refuse("`resource` names no MCP server"));
    }
    Ok(server.to_string())
}

/// The first step of a search: parse it, and read its page and server.
fn read_search(state: &AppState, body: &Bytes) -> Result<Search, ApiError> {
    let mut raw: Value = parse_json(body)?;
    let Some(obj) = raw.as_object_mut() else {
        return Err(ApiError::bad_request(
            "invalid_request",
            "expected a JSON object",
        ));
    };
    let page = SearchPage::from_request(obj.get("page"), state.authzen_max_batch)?;
    obj.remove("page");
    let server = search_server(obj.get("resource"))?;
    // The search is about `server` alone, and `search_server` checked that the members that
    // name it agree, so the resource names only it from here on.
    if let Some(resource) = obj.get_mut("resource").and_then(Value::as_object_mut) {
        resource.insert("id".into(), Value::String(server.clone()));
        resource.insert("properties".into(), json!({ "server": server }));
    }
    // The request has no `action`: each candidate becomes one. Until then the call names the
    // server only.
    obj.insert(
        "action".into(),
        json!({ "name": "", "properties": { "server": server } }),
    );
    Ok(Search { raw, page, server })
}

fn search_actions(
    state: &AppState,
    tenant: &TenantState,
    headers: &HeaderMap,
    search: Search,
    bearer: Option<Bearer>,
    peps: &PepKeys,
    _: &Asker,
) -> Result<Value, ApiError> {
    let clients = &peps.clients;
    let Search {
        mut raw,
        page,
        server,
    } = search;
    let pep = pep_assertion(
        state,
        tenant.id(),
        &clients.peps,
        &peps.fetched,
        &peps.cert,
        headers,
        &mut raw,
    )?;
    let a = admit(
        state,
        tenant,
        &clients.peps,
        headers,
        &peps.cert,
        bearer.as_ref(),
        pep.as_deref(),
        raw,
    )?;
    // `[limits] authzen_search_requests_per_minute`, per run (the root lease of the bearer's
    // chain, or of a PEP's issued unsigned chain): only once the caller has authenticated, so
    // a caller without the credentials cannot use up a run's searches, and before any
    // candidate is evaluated. A search over it writes no record; this bounds how fast a run
    // can try arguments, and the record of each answered search shows that it did (SR-117).
    if let Some(run) = attenuo_core::chain_id_of(&a.chain) {
        state.limits.admit_search(tenant.id(), &run)?;
    }
    if a.req
        .context
        .as_ref()
        .and_then(|c| c.get("approval_token"))
        .is_some_and(|t| !t.is_null())
    {
        return Err(ApiError::bad_request(
            "invalid_request",
            "context.approval_token is not accepted by action search: an approval token is \
             spent by the one decision it names; send it to POST /access/v1/evaluation",
        )
        .with_code("approval_token_not_accepted"));
    }
    // AuthZEN 1.0 section 8.2: a token sent with another query is refused. The binding is
    // recomputed from this request, so a token only ever continues the query it came from.
    let binding = super::page::SearchBinding::new(&a.chain, &server, a.req.context.as_ref());
    let page_start = page.start(&binding)?;

    let engine = tenant.pipeline.policy_snapshot();
    // Only the catalogued tools the chain's capabilities could permit, the proxy's `tools/list`
    // filter: no other tool can be a result (the capability stage denies it), and paging over
    // them would count the catalog for the caller (SR-116).
    let caps = a.chain.effective_capabilities();
    // A chain whose resources do not allow this server (ADR-0032): every evaluation would be
    // refused, so nothing is a candidate.
    let resource_ok = tenant
        .resource_indicators
        .binding()
        .check(&server, &a.resources)
        .is_ok();
    let candidates: Vec<&str> = engine
        .catalog()
        .iter()
        .filter(|((s, _), _)| resource_ok && *s == server)
        .map(|((_, tool), _)| tool.as_str())
        .filter(|tool| {
            caps.is_some_and(|c| attenuo_proxy::filter::could_permit_tool(c, &server, tool))
        })
        .collect();
    let start = page_start.min(candidates.len());
    let end = start.saturating_add(page.limit).min(candidates.len());
    let window = &candidates[start..end];
    let allowed = tenant
        .pipeline
        .would_allow(&engine, &a.chain, &a.call, window, a.now)
        // The request went while this waited for its turn: nobody is answered, and no record
        // says that every tool was looked at.
        .ok_or_else(crate::error::overloaded)?;
    let results: Vec<Value> = window
        .iter()
        .zip(allowed)
        .filter(|(_, allow)| *allow)
        .map(|(tool, _)| json!({ "name": tool, "properties": { "server": server } }))
        .collect();
    let next_token = if end < candidates.len() {
        super::page::encode_search(end as u64, &binding)
    } else {
        String::new()
    };
    // One record per answered search, not per candidate (SR-117): the arguments are the call's,
    // as an evaluation of the same `context.input` digests them, and the counts of this page.
    // Not a decision: no decision metric, no charge, no approval. A failed append fails the
    // search, as it fails an issuance: nothing is answered that the log does not show.
    let mut call = a.call.clone();
    call.server.clone_from(&server);
    call.tool = SEARCH_AUDIT_TOOL.to_string();
    let record = attenuo_core::DecisionRecord::new(
        a.now,
        attenuo_core::Decision::Allow,
        attenuo_core::REASON_SEARCH_ANSWERED,
        &a.chain,
        &call,
        Vec::new(),
    )
    .with_kind(attenuo_core::RecordKind::Search)
    .with_search(attenuo_core::SearchInfo {
        evaluated: window.len() as u64,
        permitted: results.len() as u64,
    });
    super::append_audit(state, tenant, record)?;
    // The log line says that a search ran, for whom, and how much it looked at. `server` is
    // the caller's: Debug-format it so a newline cannot forge a log line (SR-18, SR-115).
    tracing::info!(
        chain_id = attenuo_core::chain_id_of(&a.chain).unwrap_or_default(),
        server = ?server,
        evaluated = window.len(),
        permitted = results.len(),
        "AuthZEN action search"
    );
    Ok(json!({
        "page": { "next_token": next_token, "count": results.len() },
        "results": results,
    }))
}

/// `options.evaluations_semantic` of a batch (AuthZEN 1.0 section 7.1.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Semantic {
    /// Decide every entry and answer every one (the default).
    ExecuteAll,
    /// Decide in order and stop after the first deny; a failed entry counts as a deny.
    DenyOnFirstDeny,
    /// Decide in order and stop after the first permit.
    PermitOnFirstPermit,
}

impl Semantic {
    /// The semantic the request names, `execute_all` when it names none. An unknown name, or
    /// a value that is not a string, is 400 `invalid_request` before anything is decided.
    fn from_options(options: Option<&Value>) -> Result<Self, ApiError> {
        match options.and_then(|o| o.get("evaluations_semantic")) {
            None | Some(Value::Null) => Ok(Self::ExecuteAll),
            Some(Value::String(s)) => match s.as_str() {
                "execute_all" => Ok(Self::ExecuteAll),
                "deny_on_first_deny" => Ok(Self::DenyOnFirstDeny),
                "permit_on_first_permit" => Ok(Self::PermitOnFirstPermit),
                other => Err(ApiError::bad_request(
                    "invalid_request",
                    format!(
                        "evaluations_semantic `{other}` is not supported; use `execute_all`, \
                         `deny_on_first_deny` or `permit_on_first_permit`"
                    ),
                )),
            },
            Some(_) => Err(ApiError::bad_request(
                "invalid_request",
                "evaluations_semantic must be a string",
            )),
        }
    }

    /// Whether the batch stops after an entry with this decision. The entries after it are not
    /// decided, not audited and not answered: the answer is shorter than the request, as in the
    /// section 7.1.2.1 examples.
    fn stops_at(self, decision: bool) -> bool {
        match self {
            Self::ExecuteAll => false,
            Self::DenyOnFirstDeny => !decision,
            Self::PermitOnFirstPermit => decision,
        }
    }
}

fn item_error(e: &ApiError) -> Value {
    e.debug_check();
    json!({
        "decision": false,
        "context": { "error": { "status": e.status.as_u16(), "code": e.stable_code(), "message": e.detail } },
    })
}

/// The request identifier header of the AuthZEN HTTPS binding (AuthZEN 1.0 section 10.1.3).
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Middleware for the AuthZEN routes: a request that carries `X-Request-ID` gets the same value
/// back on its response, whatever the status (AuthZEN 1.0 section 10.1.3: the PDP MUST echo
/// it). Only the first value is echoed; a header value cannot hold a line break, so it cannot
/// split the response.
pub async fn echo_request_id(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let id = req.headers().get(REQUEST_ID_HEADER).cloned();
    let mut resp = next.run(req).await;
    if let Some(id) = id {
        resp.headers_mut()
            .insert(header::HeaderName::from_static(REQUEST_ID_HEADER), id);
    }
    resp
}

fn with_challenge(mut resp: Response) -> Response {
    if resp.status() == StatusCode::UNAUTHORIZED
        && !resp.headers().contains_key(header::WWW_AUTHENTICATE)
    {
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"attenuo\""),
        );
    }
    resp
}

/// The `Authorization` header split into its scheme and value.
fn authorization(headers: &HeaderMap) -> Result<Option<(String, &str)>, ApiError> {
    let Some(raw) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let raw = raw.to_str().map_err(|_| {
        ApiError::unauthorized(REASON_INVALID_TOKEN, "authorization header is not ASCII")
    })?;
    match raw.split_once(' ') {
        Some((scheme, value)) if !value.trim().is_empty() => {
            Ok(Some((scheme.to_ascii_lowercase(), value.trim())))
        }
        _ => Err(ApiError::unauthorized(
            REASON_INVALID_TOKEN,
            "expected `Authorization: Bearer <token>`",
        )),
    }
}

/// The first step of an evaluation: parse it.
fn read_evaluation(_: &AppState, body: &Bytes) -> Result<Value, ApiError> {
    parse_json(body)
}

fn evaluate(
    state: &AppState,
    tenant: &TenantState,
    headers: &HeaderMap,
    mut value: Value,
    bearer: Option<Bearer>,
    peps: &PepKeys,
    _: &Asker,
) -> Result<EvaluationResponse, ApiError> {
    let clients = &peps.clients;
    let pep = pep_assertion(
        state,
        tenant.id(),
        &clients.peps,
        &peps.fetched,
        &peps.cert,
        headers,
        &mut value,
    )?;
    evaluate_value(
        state,
        tenant,
        &clients.peps,
        headers,
        &peps.cert,
        bearer.as_ref(),
        pep.as_deref(),
        value,
    )
}

/// A PEP's `private_key_jwt` client assertion (`client_assertion_type` and
/// `client_assertion` at the top level of the body), verified against `[[peps]]` and used
/// once: the PEP's id, or `None` when the body has no assertion. The fields are removed from
/// the body. `pep_id`, when sent, must equal the assertion's `sub`; a `pep_secret` or HTTP
/// Basic credentials alongside it are `multiple_client_auth`.
fn pep_assertion(
    state: &AppState,
    tenant: &TenantId,
    peps: &clientauth::Clients,
    fetched: &clientauth::FetchedKey,
    cert: &ConnCert,
    headers: &HeaderMap,
    body: &mut Value,
) -> Result<Option<String>, ApiError> {
    let Some(obj) = body.as_object_mut() else {
        return Ok(None);
    };
    let Some(assertion) = clientauth::take_client_assertion(obj)? else {
        return Ok(None);
    };
    let field = |k: &str| obj.get(k).and_then(Value::as_str);
    let now = state.now();
    let pep = peps.authenticate_with(
        headers,
        field("pep_id"),
        field("pep_secret"),
        Some(&assertion),
        fetched,
        cert.get(),
        now,
    )?;
    pep.commit(&state.replay, tenant, now).map(Some)
}

/// The `[[agents]]` and `[[peps]]` one AuthZEN request is checked against, the key of its
/// client assertion when the PEP's entry has `jwks_url` (fetched on the async side, before
/// the request goes to the blocking pool, where it is checked: [`pep_assertion`]), and the
/// TLS client certificate of its connection.
struct PepKeys {
    clients: Arc<clientauth::ClientSets>,
    fetched: clientauth::FetchedKey,
    /// Set by the accept loop only ([`crate::listen`]), never from a header.
    cert: ConnCert,
}

/// The TLS client certificate of an AuthZEN request's connection, and the PEP ids it has
/// authenticated during this request. A batch's entries share one request: the first entry
/// that authenticates a `pep_id` by the certificate makes the check (a thumbprint compare,
/// and a webpki check and a signature verification in [`ClientCertificate::check_usable`]),
/// and later entries with the same `pep_id` reuse its result. A refusal is not kept: it
/// refuses the whole request (401), so no later entry is decided. One request takes one
/// snapshot of the lists ([`PepKeys`]), so the result cannot go stale within it.
pub(crate) struct ConnCert {
    cert: Option<ClientCertificate>,
    /// For a PEP with `jwks_url` and `tls_client_cert_from_jwks` that the request names: the
    /// lookup of the certificate in its key set, made on the async side
    /// ([`clientauth::Clients::fetch_certificate`]).
    fetched: clientauth::FetchedKey,
    authenticated: std::sync::Mutex<Vec<String>>,
}

impl ConnCert {
    #[cfg(test)]
    pub(crate) fn new(cert: Option<ClientCertificate>) -> Self {
        Self::with_fetched(cert, clientauth::FetchedKey::none())
    }

    fn with_fetched(cert: Option<ClientCertificate>, fetched: clientauth::FetchedKey) -> Self {
        Self {
            cert,
            fetched,
            authenticated: std::sync::Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn get(&self) -> Option<&ClientCertificate> {
        self.cert.as_ref()
    }

    /// The PEP `pep_id`, authenticated by `check` the first time this request asks for it
    /// and taken from the earlier result after that. `check` returns the id and whether it
    /// authenticated by the certificate; only such a result is kept (the request's headers,
    /// and so a Basic credential, are the same for every entry).
    pub(crate) fn authenticate_once(
        &self,
        pep_id: &str,
        check: impl FnOnce() -> Result<(String, bool), ApiError>,
    ) -> Result<String, ApiError> {
        let mut done = self
            .authenticated
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if done.iter().any(|id| id == pep_id) {
            return Ok(pep_id.to_owned());
        }
        let (id, by_cert) = check()?;
        if by_cert && id == pep_id {
            done.push(id.clone());
        }
        Ok(id)
    }
}

impl PepKeys {
    /// The lists in force, and the key of the body's assertion. Only for a caller that may
    /// authenticate ([`caller_may_authenticate`]).
    async fn fetch(
        state: &AppState,
        tenant: &TenantState,
        headers: &HeaderMap,
        body: &Bytes,
        batch: bool,
        cert: Option<ClientCertificate>,
    ) -> Self {
        let clients = tenant.clients.snapshot();
        // The body as the check reads it: a JSON object whose member written last wins when
        // one is written twice, so this view and the check agree. The top-level
        // `client_assertion` (the only place it may be), `pep_id`, `pep_secret` and
        // `evaluations` are read from it. A body that does not parse is refused later, by the
        // check that parses it.
        let top = (clients.peps.fetches_keys() || clients.peps.fetches_certificates())
            .then(|| serde_json::from_slice::<Map<String, Value>>(body).ok())
            .flatten();
        let assertion = top
            .as_ref()
            .and_then(|t| t.get("client_assertion"))
            .and_then(Value::as_str);
        let fetched = match &top {
            Some(_) => clients.peps.fetch_key(assertion).await,
            None => clientauth::FetchedKey::none(),
        };
        // For a PEP with `jwks_url` and `tls_client_cert_from_jwks` that names itself with
        // `pep_id` over a connection with a certificate and sends no assertion and no Basic
        // credentials: the lookup of the certificate in its key set. At most one per entry
        // of `[[peps]]` with these settings, whatever the body holds
        // ([`certificate_pep_ids`]), and at most `clientauth::MAX_CERTIFICATE_LOOKUPS`.
        let mut cert_fetched = clientauth::FetchedKey::none();
        if let Some(t) = top
            .as_ref()
            .filter(|_| assertion.is_none() && cert.is_some())
        {
            if clientauth::basic_credentials(headers).is_ok_and(|b| b.is_none()) {
                // Only a batch reads `evaluations`; the other endpoints ignore it.
                let entries = t
                    .get("evaluations")
                    .and_then(Value::as_array)
                    .filter(|_| batch);
                let ids = certificate_pep_ids(
                    t.get("pep_id"),
                    t.get("pep_secret"),
                    entries.map(Vec::as_slice),
                    |id| clients.peps.fetches_certificates_of(id),
                );
                clients
                    .peps
                    .fetch_certificate(&mut cert_fetched, &ids, cert.as_ref(), state.now())
                    .await;
            }
        }
        Self {
            clients,
            fetched,
            cert: ConnCert::with_fetched(cert, cert_fetched),
        }
    }
}

/// The `pep_id`s of a body whose key sets [`PepKeys::fetch`] looks the connection's certificate
/// up in: each id a check of the request may authenticate by its certificate alone, and only
/// those `wanted` says fetch certificates (entries with `jwks_url` and
/// `tls_client_cert_from_jwks`), each once, in the order of the body. So the list is never
/// longer than the number of such entries, whatever the body holds.
///
/// `top_id` and `top_secret` are the top-level `pep_id` and `pep_secret`, and `entries` the
/// `evaluations` of a batch. An evaluation of `entries` is checked with the top-level members
/// it does not set (see [`evaluate_batch`]), so its `pep_id` and `pep_secret` are its own when
/// present and the top-level ones otherwise. Without entries (none, or an empty array) the
/// top level is the one evaluation. An id whose evaluation carries a `pep_secret` is skipped:
/// that evaluation authenticates with the secret, never with the certificate.
fn certificate_pep_ids<'a>(
    top_id: Option<&'a Value>,
    top_secret: Option<&'a Value>,
    entries: Option<&'a [Value]>,
    wanted: impl Fn(&str) -> bool,
) -> Vec<&'a str> {
    let text = |v: Option<&'a Value>| v.and_then(Value::as_str);
    let entries = entries.unwrap_or_default();
    let top = (entries.is_empty()).then(|| (text(top_id), text(top_secret).is_some()));
    let named = top.into_iter().chain(entries.iter().map(|e| {
        let field = |k: &str, default: Option<&'a Value>| e.get(k).or(default);
        (
            text(field("pep_id", top_id)),
            text(field("pep_secret", top_secret)).is_some(),
        )
    }));
    let mut ids: Vec<&'a str> = Vec::new();
    for (id, with_secret) in named {
        let Some(id) = id.filter(|_| !with_secret) else {
            continue;
        };
        if !ids.contains(&id) && wanted(id) {
            ids.push(id);
        }
    }
    ids
}

/// The bearer's chain and DPoP binding, checked once per HTTP request: a batch's entries share
/// it, and a DPoP proof can be used only once.
struct Bearer {
    chain: DelegationChain,
    dpop_bound: bool,
    /// The token's `cnf.jkt` when `dpop_bound`.
    jkt: Option<String>,
    /// The token is bound to a TLS client certificate and the request showed it.
    cert_bound: bool,
    /// The token's `cnf.x5t#S256` when `cert_bound`.
    x5t_s256: Option<String>,
    /// The RFC 8707 resources the token is bound to (ADR-0032); empty for none.
    resources: Vec<String>,
}

/// Verify the `Authorization: Bearer` (or `DPoP`) token and its DPoP proof, if the request has
/// one, or, for a token bound to a TLS client certificate, that `cert` (the request's
/// certificate) is that one. A PEP that calls with its own certificate cannot present such a
/// token for an agent: the certificate it shows is its own. `Ok(None)` without a bearer (no
/// header, or HTTP Basic for a PEP).
fn bearer_auth(
    state: &AppState,
    tenant: &TenantState,
    headers: &HeaderMap,
    cert: Option<&ClientCertificate>,
    path: &str,
) -> Result<Option<Bearer>, ApiError> {
    let auth = authorization(headers)?;
    let token = match &auth {
        Some((scheme, token)) if scheme == "bearer" || scheme == "dpop" => *token,
        Some((scheme, _)) if scheme == "basic" => return Ok(None),
        Some(_) => {
            return Err(ApiError::unauthorized(
                REASON_INVALID_TOKEN,
                "expected `Authorization: Bearer <token>`",
            ))
        }
        None => return Ok(None),
    };
    let now = state.now();
    let v = tenant
        .keys()
        .verifier
        .verify_ignoring_resources(token, now)
        .map_err(|e| ApiError::bad_token(&e))?;
    let binding = crate::cert_binding::check_presented(
        &state.dpop,
        &crate::cert_binding::Presented {
            cnf: v.claims.cnf.as_ref(),
            token,
            proof: crate::dpop::header_proof(headers)?,
            dpop_scheme: crate::cert_binding::dpop_scheme(headers),
            cert: cert.map(ClientCertificate::sha256),
            method: "POST",
            url: &state.dpop.expected_url_for(headers, &tenant.path(path)),
            tenant: tenant.id(),
        },
        now,
    )?;
    if binding.cert() {
        crate::cert_binding::check_revocation(&tenant.clients, &v.chain, cert, now)?;
    }
    let dpop_bound = binding.dpop();
    let jkt = dpop_bound
        .then(|| {
            v.claims
                .cnf
                .as_ref()
                .and_then(|c| c.key_thumbprint().map(str::to_owned))
        })
        .flatten();
    let x5t_s256 = binding
        .cert()
        .then(|| {
            v.claims
                .cnf
                .as_ref()
                .and_then(|c| c.cert_thumbprint().map(str::to_owned))
        })
        .flatten();
    Ok(Some(Bearer {
        chain: v.chain,
        dpop_bound,
        jkt,
        cert_bound: binding.cert(),
        x5t_s256,
        resources: v.claims.resources,
    }))
}

/// An evaluation request whose caller is authenticated and whose chain is the bearer's, or a
/// PEP's unsigned chain this server issued ([`admit`]).
struct Admitted {
    req: EvaluationRequest,
    chain: DelegationChain,
    /// The call, with `dpop_bound` set from the bearer.
    call: attenuo_core::ToolCall,
    /// The caller proved it is a `[[peps]]` entry, which decides whether it sees diagnostics.
    pep_authenticated: bool,
    /// The RFC 8707 resources the chain's last hop is bound to (ADR-0032): the bearer's, or
    /// for a PEP's unsigned body chain those recorded with the last hop's lease when it was
    /// issued. Empty for a token bound to none.
    resources: Vec<String>,
    /// The time the request was admitted at; the decision is made as of it too.
    now: time::OffsetDateTime,
}

/// Authenticate the caller of one evaluation and settle its chain and call, deciding nothing:
/// the bearer's chain (checked against a body chain), or with `[authzen] allow_unsigned_chain`
/// a PEP's unsigned body chain checked against what this server issued. `pep_by_assertion` is
/// the PEP a client assertion of the request authenticated ([`pep_assertion`]); without one, a
/// PEP authenticates with its secret. Shared by the evaluation endpoints and action search, so
/// the three admit exactly the same callers.
#[allow(clippy::too_many_arguments)]
fn admit(
    state: &AppState,
    tenant: &TenantState,
    peps: &clientauth::Clients,
    headers: &HeaderMap,
    conn: &ConnCert,
    bearer: Option<&Bearer>,
    pep_by_assertion: Option<&str>,
    raw: Value,
) -> Result<Admitted, ApiError> {
    let cert = conn.get();
    if raw.get("client_assertion").is_some() || raw.get("client_assertion_type").is_some() {
        // Only the request's top level may carry an assertion (see `pep_assertion`).
        return Err(clientauth::invalid_request(
            "malformed_request",
            "client_assertion goes at the top level of the request, not in an evaluation",
        ));
    }
    let pep_field = |k: &str| raw.get(k).and_then(Value::as_str).map(str::to_owned);
    let (pep_id, pep_secret) = (pep_field("pep_id"), pep_field("pep_secret"));
    if pep_by_assertion.is_some() && pep_secret.is_some() {
        return Err(clientauth::invalid_request(
            "multiple_client_auth",
            "use either pep_secret or client_assertion, not both (RFC 6749 §2.3)",
        ));
    }
    let mut req: EvaluationRequest = serde_json::from_value(raw)
        .map_err(|e| ApiError::bad_request("invalid_request", e.to_string()))?;
    let now = state.now();

    // `body_chain_pep`: the PEP whose unsigned body chain is used. `pep_authenticated`: the
    // caller proved it is a `[[peps]]` entry, which decides whether it sees diagnostics.
    let (body_chain_pep, pep_authenticated) = match bearer {
        Some(b) => {
            attach_chain(&mut req, &b.chain)?;
            // A PEP forwarding an agent's token may authenticate itself in the body (the
            // `Authorization` header holds the bearer) to receive diagnostics.
            // Or with its TLS client certificate and `pep_id` (RFC 8705).
            let pep = match (pep_by_assertion, pep_secret.as_deref()) {
                (Some(pep), _) => Some(pep.to_owned()),
                (None, Some(secret)) => Some(
                    peps.authenticate(headers, pep_id.as_deref(), Some(secret), None, cert, now)?
                        .commit(&state.replay, tenant.id(), now)?,
                ),
                (None, None) if pep_id.is_some() && cert.is_some() => Some(by_certificate(
                    state,
                    tenant.id(),
                    peps,
                    headers,
                    conn,
                    pep_id.as_deref(),
                    now,
                )?),
                (None, None) => None,
            };
            (None, pep.is_some())
        }
        None => {
            if !state.authzen_allow_unsigned_chain {
                return Err(missing_bearer());
            }
            let id = match pep_by_assertion {
                Some(pep) => pep.to_owned(),
                None if pep_secret.is_none() && pep_id.is_some() && cert.is_some() => {
                    by_certificate(
                        state,
                        tenant.id(),
                        peps,
                        headers,
                        conn,
                        pep_id.as_deref(),
                        now,
                    )?
                }
                None => peps
                    .authenticate(
                        headers,
                        pep_id.as_deref(),
                        pep_secret.as_deref(),
                        None,
                        cert,
                        now,
                    )?
                    .commit(&state.replay, tenant.id(), now)?,
            };
            (Some(id), true)
        }
    };

    let (chain_value, call) = chain_and_call(&req)?;
    if let Some(pep) = body_chain_pep {
        chain_value
            .validate_at(now, tenant.keys().verifier.max_depth())
            .map_err(|e| {
                // The code `POST /admin/policies/check` answers a chain that does not validate.
                ApiError::bad_request("invalid_request", e.to_string()).with_code(INVALID_CHAIN)
            })?;
        // Whatever the state of its leases, which the pipeline judges: one that is unknown has no
        // binding. A store that cannot be read is a server fault, as in the other routes.
        let status = tenant.stores.leases.check_all(&chain_value.leases(), now)?;
        if !crate::authz::issued_here(tenant.id(), &status, &chain_value) {
            tracing::warn!(pep = ?pep, "AuthZEN body chain was not issued here");
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                CHAIN_NOT_ISSUED,
                crate::authz::CHAIN_NOT_ISSUED_DETAIL,
            ));
        }
        tracing::debug!(pep = ?pep, "AuthZEN body chain accepted from an authenticated PEP");
    }
    // RFC 8707 (ADR-0032). Every hop's lease is bound to the chain prefix it was issued for
    // (checked above), and each lease to one token, so the last hop's lease names the token
    // whose resources hold for this chain.
    // Without a bearer the chain is a PEP's body chain, validated and matched above.
    let resources = match (bearer, chain_value.hops.last()) {
        (Some(b), _) => b.resources.clone(),
        (None, Some(hop)) => tenant.stores.leases.resources(&hop.lease)?,
        // `validate_at` refuses a chain with no hops; never read one as unbound.
        (None, None) => {
            return Err(
                ApiError::bad_request("invalid_request", "the chain has no hops")
                    .with_code(INVALID_CHAIN),
            )
        }
    };
    let call = call
        .with_dpop_bound(bearer.is_some_and(|b| b.dpop_bound))
        .with_cert_bound(bearer.is_some_and(|b| b.cert_bound));
    Ok(Admitted {
        req,
        chain: chain_value,
        call,
        pep_authenticated,
        resources,
        now,
    })
}

/// A PEP that names itself with `pep_id` and sends no `pep_secret` and no assertion, over a
/// connection with a TLS client certificate: authenticated as [`clientauth::Clients::authenticate`]
/// decides (Basic credentials, if any, decide instead of the certificate), at most once per
/// request and `pep_id` ([`ConnCert::authenticate_once`]).
fn by_certificate(
    state: &AppState,
    tenant: &TenantId,
    peps: &clientauth::Clients,
    headers: &HeaderMap,
    conn: &ConnCert,
    pep_id: Option<&str>,
    now: time::OffsetDateTime,
) -> Result<String, ApiError> {
    let check = || {
        let a =
            peps.authenticate_with(headers, pep_id, None, None, &conn.fetched, conn.get(), now)?;
        let by_cert = a.client_cert_audit().is_some();
        Ok((a.commit(&state.replay, tenant, now)?, by_cert))
    };
    match pep_id {
        Some(id) => conn.authenticate_once(id, check),
        None => check().map(|(id, _)| id),
    }
}

/// Decide one evaluation: [`admit`], then the pipeline's decision.
#[allow(clippy::too_many_arguments)]
fn evaluate_value(
    state: &AppState,
    tenant: &TenantState,
    peps: &clientauth::Clients,
    headers: &HeaderMap,
    cert: &ConnCert,
    bearer: Option<&Bearer>,
    pep_by_assertion: Option<&str>,
    raw: Value,
) -> Result<EvaluationResponse, ApiError> {
    evaluate_kept(
        state,
        tenant,
        peps,
        headers,
        cert,
        bearer,
        pep_by_assertion,
        raw,
    )
    .map(|(r, _)| r)
}

/// An allowed evaluation of a batch, kept for the re-check before the batch is answered
/// (ADR-0037 section 11): not the call's arguments, and one chain for all entries under the
/// same one, so what a batch keeps does not grow with its defaults times its entries.
struct KeptAllow {
    chain: Arc<DelegationChain>,
    call: KeptCall,
    pep_authenticated: bool,
}

/// An allowed evaluation as it was decided.
struct Allowed {
    chain: DelegationChain,
    call: ToolCall,
    decision_id: uuid::Uuid,
    pep_authenticated: bool,
}

impl Allowed {
    /// What is kept of it beside `kept`, the entries of its batch kept before.
    fn keep(self, kept: &[(usize, KeptAllow)]) -> KeptAllow {
        let chain = kept
            .iter()
            .find(|(_, k)| *k.chain == self.chain)
            .map_or_else(|| Arc::new(self.chain), |(_, k)| Arc::clone(&k.chain));
        KeptAllow {
            chain,
            call: KeptCall::new(self.call, self.decision_id),
            pep_authenticated: self.pep_authenticated,
        }
    }
}

/// [`evaluate_value`], also returning what the re-check of an allowed evaluation needs.
#[allow(clippy::too_many_arguments)]
fn evaluate_kept(
    state: &AppState,
    tenant: &TenantState,
    peps: &clientauth::Clients,
    headers: &HeaderMap,
    cert: &ConnCert,
    bearer: Option<&Bearer>,
    pep_by_assertion: Option<&str>,
    raw: Value,
) -> Result<(EvaluationResponse, Option<Allowed>), ApiError> {
    let Admitted {
        req,
        chain: chain_value,
        call,
        pep_authenticated,
        resources,
        now,
    } = admit(
        state,
        tenant,
        peps,
        headers,
        cert,
        bearer,
        pep_by_assertion,
        raw,
    )?;
    // A request that found its tenant's state before a tenants reload replaced, disabled or
    // removed it is not decided on it: a deny record and `decision: false`, as the MCP proxy
    // answers `tenant_changed`.
    if !crate::tenancy::in_force(state, tenant) {
        let decision_id =
            tenant
                .pipeline
                .record_rejection(&chain_value, &call, TENANT_CHANGED, now);
        return Ok((refused_answer(TENANT_CHANGED, decision_id), None));
    }
    let approval_token = match req.context.as_ref().and_then(|c| c.get("approval_token")) {
        None | Some(Value::Null) => None,
        Some(Value::String(t)) => Some(t.clone()),
        Some(_) => {
            return Err(ApiError::bad_request(
                "invalid_request",
                "context.approval_token must be a string",
            ))
        }
    };
    // RFC 8707 (ADR-0032): the chain's resources (the bearer's, or those of a PEP's body
    // chain's last lease) allow this server, as the proxy checks them on `/mcp/{server}`. A
    // refusal is a `deny` record and `decision: false`, before the pipeline: nothing is
    // charged and no approval is asked for.
    if let Err(reason) = tenant
        .resource_indicators
        .binding()
        .check(&call.server, &resources)
    {
        let decision_id = tenant
            .pipeline
            .record_rejection(&chain_value, &call, reason, now);
        return Ok((refused_answer(reason, decision_id), None));
    }
    let ctx = attenuo_proxy::CallContext {
        approval_token,
        jkt: bearer.and_then(|b| b.jkt.clone()),
        x5t_s256: bearer.and_then(|b| b.x5t_s256.clone()),
        // With a bearer, the chain is the token's own (`attach_chain`); without one it is a
        // PEP's body chain (ADR-0033).
        token_presented: bearer.is_some(),
    };
    let mut d = tenant.pipeline.decide_with(&chain_value, &call, &ctx, now);
    // The pipeline checked the leases again after its append; the tenant's state is checked
    // again at the same point. An allow decided on a state no longer in force is stopped with
    // a follow-up deny naming it, never answered `true`.
    if d.is_allow() && !crate::tenancy::in_force(state, tenant) {
        d = stop_replaced(&tenant.pipeline, &chain_value, &call, d.decision_id, now);
    }
    let allowed = d.is_allow().then_some(d.decision_id);
    let answer = answer(state, &call, d, pep_authenticated);
    let allowed = allowed.map(|decision_id| Allowed {
        chain: chain_value,
        call,
        decision_id,
        pep_authenticated,
    });
    Ok((answer, allowed))
}

/// `decision: false` for a call refused with `reason` before the pipeline, its deny record
/// `decision_id`.
fn refused_answer(reason: &str, decision_id: uuid::Uuid) -> EvaluationResponse {
    EvaluationResponse {
        decision: false,
        context: Some(json!({
            "reason": reason,
            "policy_ids": [],
            "diagnostics": [],
            "decision_id": decision_id,
        })),
    }
}

/// The AuthZEN answer to the pipeline's decision `d` about `call`.
fn answer(
    state: &AppState,
    call: &ToolCall,
    mut d: crate::authz::PipelineDecision,
    pep_authenticated: bool,
) -> EvaluationResponse {
    let allow = d.is_allow();
    // Diagnostics name effective capabilities, lease ids and Cedar errors: reconnaissance for
    // anyone holding a token. Only PEPs get them unless configured otherwise (SR-17).
    let diagnostics = if state.authzen_diagnostics.allows(pep_authenticated) {
        std::mem::take(&mut d.diagnostics)
    } else {
        Vec::new()
    };
    let mut context = json!({
        "reason": d.reason,
        "policy_ids": d.policy_ids,
        "diagnostics": diagnostics,
        "decision_id": d.decision_id,
    });
    // Only on a deny of the platform guard (ADR-0039 section 5): without one the context is
    // as before.
    if let Some(source) = &d.policy_source {
        context["policy_source"] = json!(source);
    }
    if d.reason == attenuo_policy::REASON_APPROVAL_REQUIRED {
        // What an approval is bound to (ADR-0009), as the proxy's `-32008` carries it.
        context["call_hash"] = json!(call.call_hash());
        if let Some(a) = &d.approval {
            context["approval_id"] = json!(a.approval_id);
            context["expires_at"] = json!(a
                .expires_at
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default());
        }
    }
    if let Some(declined) = &d.declined {
        // ADR-0029: the declined approval that blocks asking again, as the proxy's `-32003`
        // carries it.
        context["approval_id"] = json!(declined.approval_id);
        context["blocked_until"] = json!(declined
            .blocked_until
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default());
    }
    if let Some((id, by)) = &d.consumed_approval {
        context["approval"] = json!({ "id": id, "by": by });
        if d.approval_by_token {
            context["approval"]["presented"] = json!("token");
        }
    }
    // Run limits (ADR-0010): an evaluation is charged as a proxied call is. Only when a limit
    // matched, so answers about unlimited calls are unchanged.
    if d.budget.limited {
        context["budget"] = crate::authz::budget_json(&d.budget);
    }
    if let Some(hit) = &d.limit {
        context["limit"] = hit.to_json();
    }
    if let Some(charged) = &d.charged {
        context["charged"] = json!(charged.charged);
    }
    // Run usage (run-limits design section 3.5): only for a destructive tool, as on the
    // decision record, so answers about other tools are unchanged.
    if let Some(u) = &d.usage {
        context["usage"] = crate::authz::usage_json(u);
    }
    // Argument-level taint (ADR-0009 phase 2): only when an argument matched, so other
    // answers are unchanged.
    if !d.untrusted_args.is_empty() {
        context["untrusted_args"] = crate::authz::untrusted_args_json(&d.untrusted_args);
    }
    if d.untrusted_args_left_out > 0 {
        context["untrusted_args_left_out"] = json!(d.untrusted_args_left_out);
    }
    // Only when true. Its absence does not say that the index is complete: this server may not
    // have seen a result of the run at all.
    if d.index_incomplete {
        context["index_incomplete"] = json!(true);
    }
    EvaluationResponse {
        decision: allow,
        context: Some(context),
    }
}

/// Put the verified chain into `subject.properties.chain`, or check the one already there.
pub(crate) fn attach_chain(
    req: &mut EvaluationRequest,
    chain: &DelegationChain,
) -> Result<(), ApiError> {
    if req.subject.id.is_empty() {
        req.subject.id = chain
            .current_agent()
            .map(|a| a.0.clone())
            .unwrap_or_default();
    }
    let props = req
        .subject
        .properties
        .get_or_insert_with(|| Value::Object(Default::default()));
    let Some(obj) = props.as_object_mut() else {
        return Err(ApiError::bad_request(
            "invalid_request",
            "subject.properties must be an object",
        ));
    };
    match obj.get("chain") {
        None => {
            let v = serde_json::to_value(chain).map_err(ApiError::internal)?;
            obj.insert("chain".into(), v);
        }
        Some(given) => {
            let given: DelegationChain = serde_json::from_value(given.clone()).map_err(|e| {
                ApiError::bad_request("invalid_request", format!("subject.properties.chain: {e}"))
            })?;
            if &given != chain {
                return Err(ApiError::bad_request(
                    "chain_mismatch",
                    "subject.properties.chain differs from the bearer token's chain",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../authzen_cost_tests.rs"]
mod cost_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::time::Duration;

    /// A server on an in-memory store that takes unsigned chains, and its default tenant.
    fn server() -> (Arc<AppState>, TenantCtx) {
        let mut cfg = crate::config::Config::default();
        cfg.audit.sqlite_path = ":memory:".into();
        cfg.authzen.allow_unsigned_chain = true;
        let pep = json!({"id": "gateway", "secret_sha256": "ab".repeat(32)});
        cfg.peps = vec![serde_json::from_value(pep).unwrap()];
        let state = Arc::new(AppState::from_config(&cfg).unwrap());
        let tenant = TenantCtx::of(state.tenants().default_tenant().clone());
        (state, tenant)
    }

    /// A batch goes through its entries while its caller waits, and looks at none once the
    /// caller has gone.
    #[tokio::test]
    async fn a_batch_whose_caller_has_gone_goes_no_further() {
        let (state, tenant) = server();
        let (headers, body) = (HeaderMap::new(), Bytes::from_static(b"{}"));
        let peps = PepKeys::fetch(&state, &tenant, &headers, &body, true, None).await;
        let waits = Arc::new(());
        let asker = Asker(Arc::downgrade(&waits));
        let batch = || Batch {
            raw: json!({}),
            items: vec![json!(1), json!(2)],
            semantic: Some(Semantic::ExecuteAll),
        };
        let run = || evaluate_batch(&state, &tenant, &headers, batch(), None, &peps, &asker);
        let answer = run().unwrap();
        assert_eq!(answer["evaluations"].as_array().unwrap().len(), 2);
        drop(waits);
        assert_eq!(
            run().unwrap_err().status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "nobody reads this"
        );
    }

    /// The second step is told that its caller waits, and, as soon as the request is dropped,
    /// that it has gone.
    #[tokio::test]
    async fn the_second_step_learns_that_its_caller_has_gone() {
        static SEEN: AtomicU8 = AtomicU8::new(0);
        let (state, tenant) = server();
        let first: FirstStep<()> = |_, _| Ok(());
        let ask = |second: SecondStep<(), bool>| {
            let (state, tenant) = (state.clone(), tenant.clone());
            in_two_steps(
                state,
                tenant,
                Request::new(axum::body::Body::from("{}")),
                Route {
                    path: EVALUATIONS_PATH,
                    batch: true,
                    check_tenant: false,
                },
                first,
                second,
            )
        };
        let gone = ask(|_, _, _, (), _, _, asker| Ok(asker.has_gone())).await;
        assert!(!gone.unwrap().0, "the caller waits");

        let request = tokio::spawn(ask(|_, _, _, (), _, _, asker| {
            SEEN.store(1, Ordering::SeqCst);
            for _ in 0..10_000 {
                if asker.has_gone() {
                    SEEN.store(2, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(true)
        }));
        let seen = |value| async move {
            for _ in 0..10_000 {
                if SEEN.load(Ordering::SeqCst) == value {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            panic!("the second step did not come to {value}");
        };
        seen(1).await;
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        seen(2).await;
    }

    /// Names of the server or the tool that disagree are refused with their own code, and
    /// before the request is read as a chain and a call.
    #[test]
    fn disagreeing_names_have_their_own_code() {
        let req = |resource: Value| -> EvaluationRequest {
            serde_json::from_value(json!({
                "subject": {"type": "agent", "id": ""},
                "action": {"name": "read_file", "properties": {"server": "github"}},
                "resource": resource,
            }))
            .unwrap()
        };
        let e = chain_and_call(&req(json!({"type": "tool", "id": "jira/read_file"}))).unwrap_err();
        assert_eq!(
            (e.status, e.code.as_str(), e.stable_code()),
            (
                StatusCode::BAD_REQUEST,
                "invalid_request",
                AUTHZEN_NAME_MISMATCH
            )
        );
        // Names that agree go on to the other checks: here, the missing chain.
        let e =
            chain_and_call(&req(json!({"type": "tool", "id": "github/read_file"}))).unwrap_err();
        assert_eq!(
            (e.code.as_str(), e.stable_code()),
            ("invalid_request", "invalid_request")
        );
    }

    /// An action search's `resource` names one server: `resource.properties.server` and
    /// `resource.id` must agree and be strings when present (`null` is absent), else
    /// `authzen_name_mismatch`; naming none, or a tool alone, is `invalid_search_resource`.
    #[test]
    fn a_search_resource_names_one_server() {
        let code = |r: Value| match search_server(Some(&r)) {
            Ok(s) => Ok(s),
            Err(e) => {
                assert_eq!(
                    (e.status, e.code.as_str()),
                    (StatusCode::BAD_REQUEST, "invalid_request"),
                    "{r}"
                );
                Err(e.stable_code().to_owned())
            }
        };
        let ok = |s: &str| Ok::<String, String>(s.to_owned());
        let mismatch = || Err::<String, String>(AUTHZEN_NAME_MISMATCH.to_owned());
        let refused = || Err::<String, String>("invalid_search_resource".to_owned());
        for (resource, want) in [
            (json!({"id": "github"}), ok("github")),
            (
                json!({"id": "", "properties": {"server": "github"}}),
                ok("github"),
            ),
            (json!({"properties": {"server": "github"}}), ok("github")),
            (
                json!({"id": null, "properties": {"server": "github"}}),
                ok("github"),
            ),
            (
                json!({"id": "github", "properties": {"server": null}}),
                ok("github"),
            ),
            (
                json!({"id": "github", "properties": {"server": "github"}}),
                ok("github"),
            ),
            (
                json!({"id": "github/read_file", "properties": {"server": "github"}}),
                ok("github"),
            ),
            (
                json!({"id": "jira", "properties": {"server": "github"}}),
                mismatch(),
            ),
            (
                json!({"id": "githubx", "properties": {"server": "github"}}),
                mismatch(),
            ),
            (
                json!({"id": "jira/read_file", "properties": {"server": "github"}}),
                mismatch(),
            ),
            (
                json!({"id": "github", "properties": {"server": 7}}),
                mismatch(),
            ),
            (
                json!({"id": "github", "properties": {"server": ["jira"]}}),
                mismatch(),
            ),
            (
                json!({"properties": {"server": "github"}, "id": 7}),
                mismatch(),
            ),
            (json!({"id": "github/read_file"}), refused()),
            (json!({"id": ""}), refused()),
            (json!({}), refused()),
            (json!({"properties": {"server": ""}}), refused()),
        ] {
            assert_eq!(code(resource.clone()), want, "{resource}");
        }
    }

    /// The ids a batch looks a certificate up for: only those of entries with the setting,
    /// each once, however many distinct ids the body names; none whose evaluation carries a
    /// `pep_secret`, its own or the top level's.
    #[test]
    fn the_certificate_lookups_of_a_body_are_bounded_by_the_list() {
        let configured = ["gw-1", "gw-2", "gw-3"];
        let wanted = |id: &str| configured.contains(&id);
        let entries: Vec<Value> = (0..200)
            .map(|i| json!({"pep_id": format!("pep-{i}")}))
            .chain((0..50).map(|i| json!({"pep_id": configured[i % 3]})))
            .chain([json!({}), json!({"pep_id": 7}), json!("not an object")])
            .collect();
        let top = json!("gw-1");
        let ids = certificate_pep_ids(Some(&top), None, Some(&entries), wanted);
        assert_eq!(ids, ["gw-1", "gw-2", "gw-3"]);
        assert!(ids.len() <= configured.len());
        // 200 distinct ids, some of them configured: each configured one once.
        let many: Vec<String> = (0..200).map(|i| format!("p{i}")).collect();
        let entries: Vec<Value> = many.iter().map(|id| json!({"pep_id": id})).collect();
        let some = |id: &str| id.ends_with('7');
        let ids = certificate_pep_ids(None, None, Some(&entries), some);
        assert_eq!(ids.len(), many.iter().filter(|id| some(id)).count());
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "never listed twice");
        // A top-level secret covers the top level and every entry that does not replace it.
        let secret = json!("s");
        let entries = vec![
            json!({"pep_id": "gw-2"}),
            json!({"pep_id": "gw-3", "pep_secret": null}),
        ];
        assert_eq!(
            certificate_pep_ids(Some(&top), Some(&secret), Some(&entries), wanted),
            ["gw-3"]
        );
        // An entry's own secret skips that entry only.
        let entries = vec![json!({"pep_id": "gw-2", "pep_secret": "s"}), json!({})];
        assert_eq!(
            certificate_pep_ids(Some(&top), None, Some(&entries), wanted),
            ["gw-1"]
        );
        let entries = vec![json!({"pep_id": "gw-2", "pep_secret": "s"})];
        assert!(certificate_pep_ids(None, None, Some(&entries), wanted).is_empty());
        // Without entries the top level is the one evaluation; with entries it is only their
        // defaults.
        assert_eq!(
            certificate_pep_ids(Some(&top), None, None, wanted),
            ["gw-1"]
        );
        assert_eq!(
            certificate_pep_ids(Some(&top), None, Some(&[]), wanted),
            ["gw-1"]
        );
        assert!(certificate_pep_ids(Some(&top), Some(&secret), None, wanted).is_empty());
        let entries = vec![json!({"pep_id": "gw-2"})];
        assert_eq!(
            certificate_pep_ids(Some(&top), None, Some(&entries), wanted),
            ["gw-2"]
        );
    }

    /// A batch checks a PEP's certificate once per `pep_id`: later entries reuse the result. A
    /// refusal, or an id that did not authenticate by the certificate, is not kept.
    #[test]
    fn a_certificate_is_checked_once_per_request_and_pep() {
        let conn = ConnCert::new(None);
        let calls = Cell::new(0);
        let ok = |id: &str, by_cert: bool| {
            calls.set(calls.get() + 1);
            Ok((id.to_owned(), by_cert))
        };
        for _ in 0..5 {
            assert_eq!(
                conn.authenticate_once("gw", || ok("gw", true)).unwrap(),
                "gw"
            );
        }
        assert_eq!(calls.get(), 1);
        // Another id makes its own check.
        assert_eq!(
            conn.authenticate_once("gw2", || ok("gw2", true)).unwrap(),
            "gw2"
        );
        assert_eq!(
            conn.authenticate_once("gw2", || ok("gw2", true)).unwrap(),
            "gw2"
        );
        assert_eq!(calls.get(), 2);
        // Not by the certificate (Basic decided): checked every time.
        for _ in 0..3 {
            conn.authenticate_once("basic", || ok("basic", false))
                .unwrap();
        }
        assert_eq!(calls.get(), 5);
        // A refusal is not kept: the next call checks again.
        let refused = || -> Result<(String, bool), ApiError> {
            calls.set(calls.get() + 1);
            Err(ApiError::unauthorized("invalid_client", "no"))
        };
        assert!(conn.authenticate_once("bad", refused).is_err());
        assert!(conn.authenticate_once("bad", refused).is_err());
        assert_eq!(calls.get(), 7);
    }
}
