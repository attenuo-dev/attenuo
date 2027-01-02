//! JSON error responses: `{"error": "<error>", "code": "<code>", "detail": "<human-readable
//! text>"}`, plus `error_description` where one is set.
//!
//! `code` is the stable machine-readable code of the answer: its sub-code when it has one
//! (sent also as `error_description`, except for a reason set with [`ApiError::with_code`]),
//! else `error`. Every code, with its HTTP status, its JSON-RPC number and
//! whether it is also a deny `reason`, is in one table, [`ERROR_CODES`] (from
//! `attenuo_core::error_codes`, so that the proxy and the CLI read the same table). `detail` is
//! text for people and may change in any release; `error_description` keeps the sub-code it
//! carried before `code` existed and is deprecated as a machine field (RFC 6749 §5.2 means it
//! for people).

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

pub use attenuo_core::error_codes::{ErrorCode, ERROR_CODES};

/// 401 reason: no credential was sent.
pub const REASON_MISSING_TOKEN: &str = attenuo_proxy::auth::REASON_MISSING_TOKEN;
/// 401 reason: the credential is malformed, not ours, or fails verification.
pub const REASON_INVALID_TOKEN: &str = attenuo_proxy::auth::REASON_INVALID_TOKEN;
/// 401 reason: the delegation token verified but has expired.
pub const REASON_TOKEN_EXPIRED: &str = attenuo_proxy::auth::REASON_TOKEN_EXPIRED;

/// Did verification fail only because the token (or a hop of its chain) has expired?
pub fn is_expiry(e: &attenuo_token::TokenError) -> bool {
    matches!(
        e,
        attenuo_token::TokenError::Expired
            | attenuo_token::TokenError::Chain(attenuo_core::ChainError::HopExpired { .. })
    )
}

/// `detail` of every 500: the cause is in the server log only (SR-43).
pub const INTERNAL_DETAIL: &str = "internal error; the details are in the server log";

/// An error a handler returns. `code` is short and machine-readable; `detail` is for humans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    /// HTTP status of the response.
    pub status: StatusCode,
    /// OAuth-style error, sent as `error` in the body. The stable code of the answer is
    /// [`Self::stable_code`].
    pub code: String,
    /// Human-readable explanation, sent as `detail`. [`Self::internal`] sends
    /// [`INTERNAL_DETAIL`] here and keeps the cause in the log.
    pub detail: String,
    /// Stable sub-code: the answer's `code` when set, and also sent as `error_description`
    /// (RFC 6749 §5.2) unless [`Self::code_only`].
    pub description: Option<&'static str>,
    /// The sub-code is sent as `code` only, with no `error_description`: the specific reason
    /// of a refusal that never had an `error_description` (a refused renewal's
    /// `lease_revoked`, say), set by [`Self::with_code`] so that `error`, `detail` and the
    /// absence of `error_description` stay as they were.
    pub code_only: bool,
    /// The id of the `deny` audit record this refusal wrote, when it wrote one (a refused
    /// token exchange whose subject token verified, or a refused renewal whose token
    /// verified). Sent as `decision_id` in the body and in
    /// the `X-Attenuo-Decision-Id` header.
    pub decision_id: Option<uuid::Uuid>,
    /// Seconds the client should wait before it retries, sent as `Retry-After` when set (a
    /// shed request, a timed-out handler, a rate limit; see [`crate::config::LimitsSection`]).
    /// A `u32`, which holds any wait the server asks for, so that an `ApiError` stays small.
    pub retry_after: Option<u32>,
    /// More members of the body, next to `error`, `code` and `detail`: the prune boundary
    /// of a 410 `audit_pruned` (`pruned_through`, `prune_seq`, `first`).
    /// Boxed: most answers have none, and an `ApiError` stays small.
    pub extra: Option<Box<serde_json::Map<String, Value>>>,
    /// A failed client authentication this answer refuses, for the failed sign-in counters and
    /// log ([`crate::failed_auth`]). Never sent: it goes into the response's extensions only,
    /// and two answers that differ only in it are equal.
    pub(crate) failed_client: crate::failed_auth::Unsent,
}

impl ApiError {
    /// The answer to a token request that failed with `e`: as [`From`], but keys that were
    /// withdrawn answer as keys that cannot be had for now (ADR-0040 section 4). The agent that
    /// asks can do nothing about the one or the other but try again later.
    pub(crate) fn of_token_request(e: attenuo_audit::AuditError) -> Self {
        use attenuo_audit::{AuditError, SealingFault};
        match e {
            AuditError::Sealing {
                kind: SealingFault::Withdrawn,
                detail,
            } => AuditError::Sealing {
                kind: SealingFault::Unavailable,
                detail,
            }
            .into(),
            e => e.into(),
        }
    }

    /// The answer's stable code, sent as `code`: the sub-code when there is one
    /// ([`Self::with_description`], [`Self::with_code`]), `error` otherwise. Always an entry of
    /// [`ERROR_CODES`] (checked in debug builds).
    pub fn stable_code(&self) -> &str {
        self.description.unwrap_or(&self.code)
    }

    /// In a debug build, panic unless [`ERROR_CODES`] lists [`Self::stable_code`] with this
    /// status and `error`: a code that is not in the table is a bug the tests should catch.
    pub(crate) fn debug_check(&self) {
        debug_assert!(
            attenuo_core::error_codes::is_rest(
                self.stable_code(),
                self.status.as_u16(),
                &self.code
            ),
            "code `{}` with status {} and error `{}` is not in ERROR_CODES",
            self.stable_code(),
            self.status.as_u16(),
            self.code
        );
    }

    /// An error with no `error_description` and no decision id.
    pub fn new(status: StatusCode, code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            detail: detail.into(),
            description: None,
            code_only: false,
            decision_id: None,
            retry_after: None,
            extra: None,
            failed_client: crate::failed_auth::Unsent::default(),
        }
    }

    /// Mark this answer as the refusal of a failed client authentication (see
    /// [`Self::failed_client`]).
    pub(crate) fn with_failed_client(mut self, failed: crate::failed_auth::FailedClient) -> Self {
        self.failed_client = crate::failed_auth::Unsent(Some(Box::new(failed)));
        self
    }

    /// Add the member `key` to the body (never one of `error`, `code`, `detail`,
    /// `error_description` or `decision_id`, which keep their values).
    pub fn with_member(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.extra
            .get_or_insert_with(Box::default)
            .insert(key.to_owned(), value.into());
        self
    }

    /// A 410 `audit_pruned`: `detail`, and the prune boundary (`pruned_through`, the prune
    /// record's `prune_seq` and the first retained seq `first`).
    pub fn audit_pruned(detail: impl Into<String>, boundary: &attenuo_audit::Anchor) -> Self {
        Self::new(StatusCode::GONE, "audit_pruned", detail)
            .with_member("pruned_through", boundary.through_seq)
            .with_member("prune_seq", boundary.prune_seq)
            .with_member("first", boundary.through_seq + 1)
    }

    /// Ask the client to wait `seconds` (at least 1) before it retries (`Retry-After`).
    pub fn with_retry_after(mut self, seconds: u64) -> Self {
        self.retry_after = Some(u32::try_from(seconds.max(1)).unwrap_or(u32::MAX));
        self
    }

    /// Attach a stable `error_description` sub-code.
    pub fn with_description(mut self, description: &'static str) -> Self {
        self.description = Some(description);
        self.code_only = false;
        self
    }

    /// Send `code` as the answer's `code` instead of `error`, without adding an
    /// `error_description`: for a refusal whose specific reason used to reach the client only in
    /// `detail` or in the message text, and whose `error`, `detail` and other fields stay as they
    /// were for clients that read them.
    pub fn with_code(mut self, code: &'static str) -> Self {
        self.description = Some(code);
        self.code_only = true;
        self
    }

    /// Attach the id of the audit record that recorded this refusal.
    pub fn with_decision_id(mut self, id: uuid::Uuid) -> Self {
        self.decision_id = Some(id);
        self
    }

    /// Log this answer as it is sent: a `5xx` with a bound ([`log_server_error`]), any other at
    /// debug level. For an answer in another form than this type's ([`crate::scim`]);
    /// [`IntoResponse`] calls it for the others.
    pub(crate) fn log(&self) {
        if self.status.is_server_error() {
            log_server_error(
                &SERVER_ERROR_LOG,
                std::time::Instant::now(),
                self.status,
                &self.code,
                self.stable_code(),
                &self.detail,
            );
        } else {
            tracing::debug!(status = %self.status, code = ?self.code, detail = ?self.detail, "request rejected");
        }
    }

    /// A 400 with this `code`.
    pub fn bad_request(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, detail)
    }

    /// A 404 with code `not_found`.
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", detail)
    }

    /// A 401 whose body carries only the stable `reason` code, as both `detail` and
    /// `error_description` (`missing_token`, `invalid_token`, `token_expired`). `internal` (the
    /// verifier's complaint: wrong audience, unknown `kid` and so on) is logged at debug level
    /// and never returned (SR-17).
    pub fn unauthorized(reason: &'static str, internal: impl std::fmt::Display) -> Self {
        tracing::debug!(reason, detail = ?internal.to_string(), "authentication failed");
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", reason).with_description(reason)
    }

    /// A 401 for a delegation token that did not verify: `token_expired` when it verified but
    /// has expired, `invalid_token` otherwise.
    pub fn bad_token(e: &attenuo_token::TokenError) -> Self {
        let reason = if is_expiry(e) {
            REASON_TOKEN_EXPIRED
        } else {
            REASON_INVALID_TOKEN
        };
        Self::unauthorized(reason, e)
    }

    /// A 500. `internal` (a storage error, which can name a database file and its state; a
    /// path that could not be read) is logged and never returned: the body says
    /// [`INTERNAL_DETAIL`] (SR-43, completing SR-17).
    pub fn internal(internal: impl std::fmt::Display) -> Self {
        // Debug-formatted: the text can quote the request (SR-18).
        tracing::error!(detail = ?internal.to_string(), "internal error");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            INTERNAL_DETAIL,
        )
    }
}

/// The bound on the `request failed` lines of the server's `5xx` answers: one `error` line per
/// status, `error` and code a minute ([`log_server_error`]).
static SERVER_ERROR_LOG: attenuo_core::log_limit::LogLimit =
    attenuo_core::log_limit::LogLimit::new(std::time::Duration::from_secs(60));

/// Log a `5xx` answer with `status`, `error` and stable `code`: an `error` line when `limit`
/// admits that triple at `now` (with `suppressed`, the lines left out since), and a `debug`
/// line otherwise. A caller with no credential can make the server answer `5xx` as fast as it
/// asks while a dependency is down (console sign-in while the identity provider fails, say);
/// the first line of each kind of failure is still written at once. The key is made of values
/// of [`ERROR_CODES`] only, so the set of keys is small.
pub(crate) fn log_server_error(
    limit: &attenuo_core::log_limit::LogLimit,
    now: std::time::Instant,
    status: StatusCode,
    error: &str,
    code: &str,
    detail: &str,
) {
    let key = format!("{}\0{error}\0{code}", status.as_u16());
    // `detail` can quote the request (SR-18): Debug-format it.
    match limit.allow_at(&key, now) {
        Some(suppressed) => tracing::error!(
            status = status.as_u16(),
            code = ?error,
            detail = ?detail,
            suppressed,
            "request failed"
        ),
        None => tracing::debug!(
            status = status.as_u16(),
            code = ?error,
            detail = ?detail,
            "request failed"
        ),
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        self.log();
        self.debug_check();
        let code = self.stable_code();
        let mut body = json!({ "error": self.code, "code": code, "detail": self.detail });
        for (k, v) in self.extra.map(|m| *m).into_iter().flatten() {
            if let Some(obj) = body.as_object_mut() {
                obj.entry(k).or_insert(v);
            }
        }
        if let Some(d) = self.description.filter(|_| !self.code_only) {
            body["error_description"] = d.into();
        }
        if let Some(id) = self.decision_id {
            body["decision_id"] = id.to_string().into();
        }
        let mut resp = (self.status, Json(body)).into_response();
        if let Some(failed) = self.failed_client.0 {
            resp.extensions_mut().insert(*failed);
        }
        if let Some(v) = self
            .decision_id
            .and_then(|id| axum::http::HeaderValue::from_str(&id.to_string()).ok())
        {
            resp.headers_mut().insert(
                axum::http::HeaderName::from_static(attenuo_proxy::DECISION_ID_HEADER),
                v,
            );
        }
        resp.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
        if let Some(secs) = self.retry_after {
            resp.headers_mut()
                .insert(axum::http::header::RETRY_AFTER, secs.into());
        }
        if self.status == StatusCode::UNAUTHORIZED && self.code == "invalid_client" {
            // RFC 6749 §5.2: a 401 for client authentication names the scheme.
            resp.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_static("Basic realm=\"attenuo\""),
            );
        }
        if self.status == StatusCode::UNAUTHORIZED {
            // RFC 9449 §7.1: a DPoP failure names the DPoP scheme and the accepted algorithms.
            let err = match self.code.as_str() {
                crate::dpop::DPOP_REQUIRED => Some(attenuo_proxy::AuthError::DpopRequired),
                crate::dpop::INVALID_DPOP_PROOF => {
                    Some(attenuo_proxy::AuthError::InvalidDpopProof(String::new()))
                }
                crate::dpop::USE_NONCE => {
                    Some(attenuo_proxy::AuthError::UseDpopNonce(String::new()))
                }
                _ => None,
            };
            if let Some(v) =
                err.and_then(|e| axum::http::HeaderValue::from_str(&e.challenge()).ok())
            {
                resp.headers_mut()
                    .insert(axum::http::header::WWW_AUTHENTICATE, v);
            }
        }
        resp
    }
}

/// The store is too busy for this call, and nothing was written: the answer of the in-flight cap.
pub(crate) fn overloaded() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        crate::limits::OVERLOADED_DETAIL,
    )
    .with_description(crate::limits::OVERLOADED)
    .with_retry_after(1)
}

/// The one mapping of a store refusal to an HTTP answer, so a route that uses `?` on a domain
/// variant answers with its status rather than a 500.
///
/// | Variant | Status | `error` |
/// |---|---|---|
/// | `UnknownLease`, `UnknownApproval`, `UnknownCharge` | 404 | `not_found` |
/// | `ApprovalNotPending` | 409 | `approval_not_pending` |
/// | `ApprovalExpired` | 409 | `approval_expired` |
/// | `LeaseRevoked` | 409 | `lease_revoked` |
/// | `ChargeRefunded` | 409 | `already_refunded` |
/// | `TooManyPendingApprovals` | 429 | `too_many_pending_approvals` |
/// | `TenantQuotaExceeded` | 429 | `tenant_quota_exceeded`, naming the cap, not the tenant |
/// | `PruneRefused` | 409, or 410 for `audit_pruned` | the guard's code (`prune_too_recent`, ...) |
/// | `SignerLatched` | 500 | `server_error`, code `audit_signer_latched`, a fixed detail |
/// | `OutcomeUnknown` | 500 | `server_error`, code `audit_outcome_unknown`, a fixed detail |
/// | `SingleWriterLatched` | 500 | `server_error`, code `audit_single_writer_latched`, a fixed detail |
/// | storage, lock, encoding, `BindingConflict`, `HeldByOtherTenant`, `ChainNotServed`, `KeyOfAnotherChain`, `FormatGate`, `Tenancy`, `NoCheckpointSigner`, `Export`, `Jwks` | 500 | `server_error`, no detail (SR-43) |
/// | `LeaderFenced`, `NotLeader`, `ReplicationRefused` (Postgres only: this node does not lead) | 503 | `temporarily_unavailable`, code `not_leader`, `Retry-After: 1` |
/// | `RollbackDetected` (Postgres only: the database lost entries this node saw) | 503 | `temporarily_unavailable`, code `audit_rollback_detected`, `Retry-After: 1` |
/// | `Sealing` of kind `Unavailable` (the keys of sealed values cannot be had now) | 503 | `temporarily_unavailable`, code `encryption_key_unavailable`, a fixed detail, `Retry-After: 5` |
/// | `Sealing` of kind `Withdrawn` (the key service refuses the tenant's own keys) | 410 | `encryption_key_withdrawn`, a fixed detail; at the token routes 503 `encryption_key_unavailable` (`ApiError::of_token_request`) |
/// | `Sealing` of kind `KeyRefused` (the key service refuses one key, whose row may be damaged) | 500 | `server_error`, no detail |
/// | `Sealing` of kind `Refused` | 500 | `server_error`, no detail |
/// | `Sealing` of kind `NotConfigured` (a tenant without keys, asked for what is stored only sealed; no route asks yet) | 500 | `server_error`, no detail |
/// | `RevokedInPart` (a revocation failed after it revoked leases, or may have) | as the error it holds | as that error; for a `Sealing` one the detail is a fixed one |
/// | `SessionsEndedInPart` (the end of an account's console sessions failed after it began) | as the error it holds | as that error; its one route has a detail of its own (`crate::console_oidc`) |
/// | `ConnectionsDeletedInPart` (a sign-in, or the deletion of a user's stored connections, failed after it deleted some) | as the error it holds | as that error; the route of the deletion has a detail of its own (`crate::connect::deletion`) |
///
/// A route whose answer depends on more than the variant keeps its own arm before falling back
/// to this: `POST /token/renew` refuses a revoked or unknown own lease as `invalid_grant` with
/// an audited deny record, and `POST /admin/budgets/refund` reads the audit log to tell an
/// unknown decision from a pruned charge (410 `charge_pruned`). `BindingConflict` is a 500
/// because a lease is bound only once, at issuance, to a lease id the server just made: a
/// conflict there is a server fault. `Export` and `Jwks` come from offline verification, which
/// no route runs.
impl From<attenuo_audit::AuditError> for ApiError {
    fn from(e: attenuo_audit::AuditError) -> Self {
        use attenuo_audit::AuditError as E;
        match e {
            E::UnknownLease(id) => ApiError::not_found(format!("unknown lease `{id}`")),
            E::UnknownApproval(id) => ApiError::not_found(format!("unknown approval `{id}`")),
            E::UnknownCharge(id) => {
                ApiError::not_found(format!("no budget charge is recorded for decision `{id}`"))
            }
            E::ApprovalNotPending { state, .. } => ApiError::new(
                StatusCode::CONFLICT,
                "approval_not_pending",
                format!("the approval is already {state}"),
            ),
            E::ApprovalExpired(_) => ApiError::new(
                StatusCode::CONFLICT,
                "approval_expired",
                "the approval, or the lease it is bound to, has expired",
            ),
            // Only the approval routes reach this: renewal answers a revoked lease itself.
            E::LeaseRevoked(_) => ApiError::new(
                StatusCode::CONFLICT,
                "lease_revoked",
                "the lease the approval is bound to has been revoked",
            ),
            E::ChargeRefunded(id) => ApiError::new(
                StatusCode::CONFLICT,
                "already_refunded",
                format!("the charge of decision `{id}` was already refunded"),
            ),
            // Only the pipeline creates approvals, and it answers this itself (a gated call
            // with no approval to grant, SR-92); a route that ever reaches it says the same.
            E::TooManyPendingApprovals { max, .. } => ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_pending_approvals",
                format!("the run already has {max} pending approvals"),
            ),
            // A tenant at its quota of live leases or pending approvals (ADR-0039 section 8):
            // only a tenant other than the default has one, so with tenancy off nothing
            // reaches this arm. The answer names the cap, which is the caller's own tenant's.
            E::TenantQuotaExceeded { quota, max, .. } => ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                TENANT_QUOTA_EXCEEDED,
                format!(
                    "the tenant already holds {max} {} ({quota}); nothing was written",
                    quota.counted()
                ),
            ),
            E::PruneRefused { guard, detail } => {
                use attenuo_audit::PruneGuard as G;
                // Spelled out, so that the codes are the server's (and in ERROR_CODES).
                match guard {
                    G::NotAtCheckpoint => {
                        ApiError::new(StatusCode::CONFLICT, "prune_not_at_checkpoint", detail)
                    }
                    G::TooRecent => ApiError::new(StatusCode::CONFLICT, "prune_too_recent", detail),
                    G::LiveRun => ApiError::new(StatusCode::CONFLICT, "prune_live_run", detail),
                    G::SinkBehind => ApiError::new(StatusCode::CONFLICT, "sink_behind", detail),
                    G::ExportBehind => ApiError::new(StatusCode::CONFLICT, "export_behind", detail),
                    G::TooLarge => ApiError::new(StatusCode::CONFLICT, "prune_too_large", detail),
                    G::InProgress => {
                        ApiError::new(StatusCode::CONFLICT, "prune_in_progress", detail)
                    }
                    G::Conflict => ApiError::new(StatusCode::CONFLICT, "prune_conflict", detail),
                    G::ArchiveMismatch => {
                        ApiError::new(StatusCode::CONFLICT, "prune_archive_mismatch", detail)
                    }
                    G::AlreadyPruned => ApiError::new(StatusCode::GONE, "audit_pruned", detail),
                }
            }
            E::Signer(e) => signer_unavailable(&e),
            E::SignerLatched { seq } => {
                tracing::error!(
                    seq,
                    "refused: the audit checkpoint signer is latched on a changed audit row"
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    AUDIT_SIGNER_LATCHED_DETAIL,
                )
                .with_code("audit_signer_latched")
            }
            E::OutcomeUnknown { found } => {
                tracing::error!(
                    found,
                    "refused: the audit commit failed with its outcome open; the record may be \
                     in the log"
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    AUDIT_OUTCOME_UNKNOWN_DETAIL,
                )
                .with_code("audit_outcome_unknown")
            }
            // Logged once, with the seqs, by the store when it latched; each refusal says
            // only that it was refused.
            E::SingleWriterLatched { .. } => {
                tracing::error!(
                    "refused: the audit log is latched because another process wrote to it"
                );
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    AUDIT_SINGLE_WRITER_LATCHED_DETAIL,
                )
                .with_code("audit_single_writer_latched")
            }
            // A tenant at its share of the audit writer or of the store's connections: an
            // overload, answered as the in-flight cap answers, naming no tenant and no count.
            // Only a tenant other than the default has such a share, so with tenancy off
            // nothing reaches this arm.
            E::Overloaded(why) if attenuo_audit::is_tenant_share(why) => overloaded(),
            // A write of the console's accounts or groups (Postgres): an overload too, and the
            // operator can do something about it.
            E::Overloaded(attenuo_audit::ACCOUNTS_BUSY) => {
                tracing::warn!(
                    "a change of the console's accounts was not made: it waited for others longer \
                     than [store] lock_timeout_ms or statement_timeout_ms"
                );
                overloaded()
            }
            // The keys of sealed values cannot be had now (ADR-0040): a later try may succeed.
            // Nothing reaches this while `[encryption]` is refused at start.
            E::Sealing {
                kind: attenuo_audit::SealingFault::Unavailable,
                detail,
            } => {
                tracing::error!(%detail, "refused: the keys of sealed values are not available");
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    SEALING_UNAVAILABLE_DETAIL,
                )
                // The literal, as [`ENCRYPTION_KEY_UNAVAILABLE`], so the error-code scan of the
                // tests sees it.
                .with_code("encryption_key_unavailable")
                .with_retry_after(KEY_RETRY_AFTER_SECONDS)
            }
            // The key service refuses the tenant's keys: a retry changes nothing until the key's
            // owner gives access back.
            E::Sealing {
                kind: attenuo_audit::SealingFault::Withdrawn,
                detail,
            } => {
                tracing::error!(%detail, "refused: the keys of sealed values were withdrawn");
                ApiError::new(
                    StatusCode::GONE,
                    "encryption_key_withdrawn",
                    SEALING_WITHDRAWN_DETAIL,
                )
            }
            E::RevokedInPart { error, .. } => {
                let sealing = matches!(*error, E::Sealing { .. });
                let mut answer = ApiError::from(*error);
                if sealing {
                    answer.detail = REVOKED_IN_PART_DETAIL.into();
                }
                answer
            }
            E::SessionsEndedInPart { error, .. } | E::ConnectionsDeletedInPart { error, .. } => {
                ApiError::from(*error)
            }
            // Listed one by one so that a new variant needs a decision here.
            e @ (E::Database(_)
            | E::Serde(_)
            | E::TimeFormat(_)
            | E::TimeParse(_)
            | E::Storage(_)
            | E::Unstorable(_)
            | E::HeldByOtherTenant(_)
            | E::ChainNotServed(_)
            | E::KeyOfAnotherChain(_)
            | E::FormatGate { .. }
            | E::Poisoned
            | E::Corrupt { .. }
            | E::Export(_)
            | E::NoCheckpointSigner
            | E::Jwks(_)
            | E::BindingConflict(_)
            | E::Fenced { .. }
            | E::NetworkFilesystem { .. }
            | E::Overloaded(_)
            | E::SchemaTooNew { .. }
            // The store's tenancy state: read at a start and at a takeover, and for a cluster
            // report, which answers that it is not known; a route that ever meets it is a
            // server fault.
            | E::Tenancy { .. }
            // A value or key that may not be used: the cause is in the log.
            | E::Sealing { .. }) => ApiError::internal(e),
            // Only the Postgres store returns these: the database's epoch is not this node's,
            // or its self-fence has come (ADR-0037 section 2). The client goes to the leader.
            E::LeaderFenced { .. } | E::NotLeader { .. } => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                crate::cluster::NOT_LEADER_DETAIL,
            )
            .with_description(crate::cluster::NOT_LEADER)
            .with_retry_after(1),
            // The lease refused the replication settings: this node does not lead.
            E::ReplicationRefused(_) => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                crate::cluster::NOT_LEADER_DETAIL,
            )
            .with_description(crate::cluster::NOT_LEADER)
            .with_retry_after(1),
            // The node found the database rolled back (plan PR 8): it never leads again in
            // this process.
            E::RollbackDetected(_) => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                crate::cluster::ROLLBACK_DETECTED_DETAIL,
            )
            .with_description(crate::cluster::ROLLBACK_DETECTED)
            .with_retry_after(1),
        }
    }
}

/// `code` of an answer refused because a key of the sealed values the request needs cannot be
/// had now (ADR-0040 section 4).
pub const ENCRYPTION_KEY_UNAVAILABLE: &str = "encryption_key_unavailable";

/// The `Retry-After` of `503 encryption_key_unavailable`. After a failed call the key service is
/// left alone for [`attenuo_kms::RETRY_PAUSE`], and what needs a key is refused in that time
/// without asking, so a client that waits this long finds the pause over.
pub const KEY_RETRY_AFTER_SECONDS: u64 = attenuo_kms::RETRY_PAUSE.as_secs();

/// The `detail` of the `503` sent while the keys of sealed values cannot be had: fixed. It does
/// not say that nothing was changed: a token request has spent its single-use credential by
/// then. A revocation by user has details of its own ([`REVOKED_NOTHING_DETAIL`],
/// [`REVOKED_IN_PART_DETAIL`]).
pub const SEALING_UNAVAILABLE_DETAIL: &str = "the keys of the stored values this request needs \
     cannot be used right now, so it was not completed; a single-use credential it sent may be \
     used up; retry later";

/// The `detail` of the `410` sent while the key service refuses the keys of sealed values: fixed.
/// As [`SEALING_UNAVAILABLE_DETAIL`], it does not say that nothing was changed.
pub const SEALING_WITHDRAWN_DETAIL: &str = "the key service refuses the keys of the stored values \
     this request needs (the key was withdrawn, disabled or destroyed), so it was not completed; \
     it works again once access to the key is given back";

/// The `detail` of a revocation by user that failed for a key before it revoked anything: fixed.
pub const REVOKED_NOTHING_DETAIL: &str = "no lease was revoked: a key that the user's leases \
     are looked up by cannot be used; send the same call again once it can. A revocation by \
     lease, chain or session needs no key";

/// The `detail` of a revocation by user that failed for a key when it had revoked leases, or may
/// have: fixed.
pub const REVOKED_IN_PART_DETAIL: &str = "some of the user's leases may have been revoked, and \
     those stay revoked; others may still be active: a key that the user's leases are looked up \
     by cannot be used; send the same call again once it can (see the server log and the audit \
     log for the leases revoked). A revocation by lease, chain or session needs no key";

/// The answer to a revocation by `selector` that failed with `e`. By user, for a key, it says
/// whether leases may have been revoked, whatever the status is.
pub(crate) fn revocation_failed(
    selector: &attenuo_audit::LeaseSelector,
    e: attenuo_audit::AuditError,
) -> ApiError {
    let by_user = matches!(selector, attenuo_audit::LeaseSelector::Subject(_));
    let nothing = by_user && matches!(e, attenuo_audit::AuditError::Sealing { .. });
    let mut answer = ApiError::from(e);
    if nothing {
        answer.detail = REVOKED_NOTHING_DETAIL.into();
    }
    answer
}

/// The `detail` of `500 audit_signer_latched`: fixed, with no seq or row content (SR-43).
pub const AUDIT_SIGNER_LATCHED_DETAIL: &str = "the audit checkpoint signer found an audit row \
     that this server wrote changed on disk; no checkpoint or prune is made until the server \
     restarts. Verify and restore the audit database before restarting (see the server log)";

/// The `detail` of `500 audit_single_writer_latched`: fixed, with no seq (SR-43).
pub const AUDIT_SINGLE_WRITER_LATCHED_DETAIL: &str = "another process wrote to this server's \
     audit log, so the server writes no audit record and refuses every request that needs \
     one, also after a restart. Stop every server on the database, verify a copy, then \
     acknowledge the latch with `attenuo audit single-writer` (see the server log)";

/// The `detail` of `500 audit_outcome_unknown`: fixed (SR-43).
pub const AUDIT_OUTCOME_UNKNOWN_DETAIL: &str = "the audit store could not say whether this \
     request's audit record was committed, so it may be in the log; the request was not \
     applied and nothing it charged was given back (see the server log)";

/// `code` of an answer refused because the external signer that holds the issuer key
/// (`[issuer.vault]`, `[issuer.gcp_kms]`, `[issuer.pkcs11]`) gave no usable signature: nothing
/// was signed or written.
pub const SIGNER_UNAVAILABLE: &str = "signer_unavailable";

/// `code` of an answer refused because what was to be signed is longer than the external
/// signer that holds the issuer key signs. It is refused before the signer is asked when the
/// limit is known, and by the signer otherwise.
pub const SIGNER_MESSAGE_TOO_LARGE: &str = "signer_message_too_large";

/// The code of a tenant at its quota of live leases or pending approvals (`429`, ADR-0039
/// section 8): the `error` of the answer, and the diagnostic of a gated call that got no
/// approval for it.
pub const TENANT_QUOTA_EXCEEDED: &str = "tenant_quota_exceeded";

/// Audit `reason` of a token exchange or a renewal refused because the tenant holds its quota
/// of live leases ([`TENANT_QUOTA_EXCEEDED`], the same text): a `deny` record against the
/// presented chain, as the other refusals of the exchange and the renewal.
pub const REASON_TENANT_QUOTA_EXCEEDED: &str = TENANT_QUOTA_EXCEEDED;

/// `400 invalid_scope`, `code` [`SIGNER_MESSAGE_TOO_LARGE`]: the token asked for is longer than
/// the external signer signs. As the other tokens that would be too large
/// (`ChainError::TooLarge`), it is the caller's to ask for less; the same request again fails
/// again, so it is not a `503`.
fn token_too_large_to_sign() -> ApiError {
    ApiError::bad_request(
        "invalid_scope",
        "the token would be longer than the key service that holds the issuer's signing key \
         signs; nothing was signed; ask for fewer or shorter capabilities, or a shorter chain",
    )
    // The literal, as [`SIGNER_MESSAGE_TOO_LARGE`], so the error-code scan sees it.
    .with_code("signer_message_too_large")
}

/// `503 temporarily_unavailable`, `code` [`SIGNER_UNAVAILABLE`], with `Retry-After: 1`: the
/// external signer gave no usable signature. The cause (its category and the signer's words, never
/// a credential) is logged; the body says only that signing failed and to retry. An audit
/// message too long for the signer is a server fault that no retry mends: `500
/// server_error`, `code` [`SIGNER_MESSAGE_TOO_LARGE`].
pub fn signer_unavailable(e: &attenuo_token::SignerError) -> ApiError {
    if e.kind == attenuo_token::SignerErrorKind::Throttled {
        // A limit doing its work, ours or the key service's, and not a fault: under load there
        // is one for each request it turns away.
        tracing::warn!(
            backend = e.backend,
            kind = e.kind.label(),
            error = %e.detail,
            "refused: too many signatures are asked for"
        );
    } else {
        tracing::error!(
            backend = e.backend,
            kind = e.kind.label(),
            error = %e.detail,
            "refused: the external signer gave no usable signature"
        );
    }
    if e.kind == attenuo_token::SignerErrorKind::MessageTooLarge {
        return ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "the message to sign is longer than the key service that holds the issuer's signing \
             key signs; nothing was signed",
        )
        .with_code("signer_message_too_large");
    }
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "the issuer's signing key could not be used (the external signer gave no usable \
         signature); nothing was signed; retry later",
    )
    // The literal, as [`SIGNER_UNAVAILABLE`], so the error-code scan of the tests sees it.
    .with_code("signer_unavailable")
    .with_retry_after(1)
}

/// Map a token error to an OAuth-style error code and status.
///
/// Attenuation and depth violations are `invalid_scope` (the request asked for more than the
/// parent holds); every other verification failure of the subject token is `invalid_grant`,
/// with `code` `token_expired` when the token verified but has expired (or a hop of its chain
/// has); key problems are server errors.
impl From<attenuo_token::TokenError> for ApiError {
    fn from(e: attenuo_token::TokenError) -> Self {
        use attenuo_core::ChainError;
        use attenuo_token::TokenError;
        let code = match &e {
            TokenError::Chain(ChainError::DuplicateAgent { .. }) => {
                return ApiError::bad_request("invalid_request", e.to_string())
                    .with_description("duplicate_actor")
            }
            TokenError::Chain(ChainError::AttenuationViolated { .. })
            | TokenError::Chain(ChainError::TooLarge { .. })
            | TokenError::Chain(ChainError::TooDeep { .. }) => "invalid_scope",
            TokenError::ActorNotPermitted(_) => {
                return ApiError::bad_request("invalid_request", e.to_string())
                    .with_description("actor_not_permitted")
            }
            TokenError::NoLifetimeLeft(_) => {
                return ApiError::bad_request("invalid_request", e.to_string())
                    .with_description("no_lifetime_left")
            }
            TokenError::Key(_) => return ApiError::internal(e),
            TokenError::Signer(e) if e.kind == attenuo_token::SignerErrorKind::MessageTooLarge => {
                return token_too_large_to_sign()
            }
            TokenError::Signer(e) => return signer_unavailable(e),
            // RFC 8707 §2 (ADR-0032).
            TokenError::ResourceNotInParent(resource) => {
                return crate::resources::exceeds_parent(resource)
            }
            TokenError::InvalidResource(_) => "invalid_target",
            TokenError::BindingRequired => {
                return crate::dpop::DpopFailure::Required(e.to_string()).into()
            }
            // A subject token that verified but has expired: the same code as an expired
            // bearer (`token_expired`), so a client can tell "renew or re-exchange" from "give
            // up" without reading `detail`.
            _ if is_expiry(&e) => {
                return ApiError::bad_request("invalid_grant", e.to_string())
                    .with_code(REASON_TOKEN_EXPIRED)
            }
            _ => "invalid_grant",
        };
        ApiError::bad_request(code, e.to_string())
    }
}

/// `code` of a mint refused because a requested capability is not one a call can have (a
/// server or tool name that breaks the naming rules, a malformed limit, or a shorthand that is
/// not `server:tool`).
pub const INVALID_CAPABILITY: &str = "invalid_capability";
/// `code` of a mint refused because the agent id it names is empty.
pub const INVALID_AGENT: &str = "invalid_agent";
/// `code` of a root-token mint refused because the user's subject is empty.
pub const INVALID_SUBJECT: &str = "invalid_subject";
/// `code` of a mint refused because the requested lifetime gives no representable expiry.
pub const TTL_OUT_OF_RANGE: &str = "ttl_out_of_range";
/// `code` of an exchange that asks for more than the subject token holds.
pub const SCOPE_EXCEEDS_PARENT: &str = "scope_exceeds_parent";
/// `code` of an exchange whose chain would be deeper than `[issuer] max_depth`.
pub const CHAIN_TOO_DEEP: &str = "chain_too_deep";
/// `code` of a hop-0 request in which two capabilities fall under the same limited capability
/// of the root grant or of the ID-JAG ceiling: it covers the calls of both (SR-121, SR-128).
pub const LIMIT_SPLIT_AT_ROOT: &str = "limit_split_at_root";
/// `code` of a hop-0 request with a capability under one or more limited capabilities of the root
/// grant or of the ID-JAG ceiling whose limits one capability cannot carry together: the same
/// kind of limit on different arguments (SR-128).
pub const LIMIT_CONFLICT_AT_ROOT: &str = "limit_conflict_at_root";

/// `code` of a request for more capabilities than one token may hold
/// ([`attenuo_core::MAX_CAPABILITIES`], SR-123).
pub const TOO_MANY_CAPABILITIES: &str = "too_many_capabilities";
/// `code` of a request with a `one_of` longer than [`attenuo_core::MAX_ONE_OF_VALUES`] (SR-123).
pub const ONE_OF_TOO_LONG: &str = "one_of_too_long";
/// `code` of a request with more argument constraints, over all its capabilities, than
/// [`attenuo_core::MAX_CONSTRAINTS`] (SR-123).
pub const TOO_MANY_CONSTRAINTS: &str = "too_many_constraints";
/// `code` of a request with more `one_of` values, over all its capabilities, than
/// [`attenuo_core::MAX_ONE_OF_VALUES_TOTAL`] (SR-123).
pub const TOO_MANY_ONE_OF_VALUES: &str = "too_many_one_of_values";

/// The `code` of a request refused for its size.
pub(crate) fn size_code(e: &attenuo_core::SizeError) -> &'static str {
    match e {
        attenuo_core::SizeError::TooManyCapabilities { .. } => TOO_MANY_CAPABILITIES,
        attenuo_core::SizeError::OneOfTooLong { .. } => ONE_OF_TOO_LONG,
        attenuo_core::SizeError::TooManyConstraints { .. } => TOO_MANY_CONSTRAINTS,
        attenuo_core::SizeError::TooManyOneOfValues { .. } => TOO_MANY_ONE_OF_VALUES,
    }
}

/// The `detail` of a [`LIMIT_SPLIT_AT_ROOT`] refusal: names the two capabilities as requested
/// and `of`, where their limits come from, never the limits themselves (SR-124).
pub(crate) fn limit_split_detail(first: &str, second: &str, of: &str) -> String {
    format!(
        "requested capabilities `{first}` and `{second}` fall under the same limited \
         capability of {of}, and a limit there bounds one capability of the root token, not \
         each of several: ask for one capability covering both (a `one_of` or wider \
         constraint) instead"
    )
}

/// The `detail` of a [`LIMIT_CONFLICT_AT_ROOT`] refusal: names the capability as requested
/// and `of`, where the limits come from, never the limits themselves (SR-124).
pub(crate) fn limit_conflict_detail(requested: &str, of: &str) -> String {
    format!(
        "requested capability `{requested}` is under one or more limited capabilities of {of}, \
         and a root token capability must carry the limits of each of them, but their limits \
         (or the request's own and theirs) set one kind of limit on different arguments, which \
         one capability cannot carry together: ask for a capability fewer of them cover, \
         without a limit of its own on another argument"
    )
}

/// The answer to a token the server was asked to mint (an exchange's child, a root token) and
/// could not. As [`From<TokenError>`](attenuo_token::TokenError), with the request's own fault
/// named in `code` (by [`ApiError::with_code`]: status, `error` and `detail` are those of the
/// `From` mapping, with no `error_description`): a widening is `scope_exceeds_parent`, a chain
/// too deep `chain_too_deep` (both `invalid_scope`), and an invalid capability, an empty agent
/// or subject, or a lifetime out of range `invalid_capability`, `invalid_agent`,
/// `invalid_subject` or `ttl_out_of_range` (`invalid_grant`).
///
/// Only for errors of minting: a subject token whose own chain breaks these rules fails
/// verification, and [`From<TokenError>`](attenuo_token::TokenError) answers it as a grant that
/// does not verify.
pub fn mint_refusal(e: attenuo_token::TokenError) -> ApiError {
    use attenuo_core::ChainError as C;
    use attenuo_token::TokenError;
    let code = match &e {
        TokenError::Chain(C::TooLarge { source, .. })
        | TokenError::Chain(C::AttenuationViolated {
            source: attenuo_core::AttenuationError::TooLarge(source),
            ..
        }) => size_code(source),
        TokenError::Chain(C::AttenuationViolated { .. }) => SCOPE_EXCEEDS_PARENT,
        TokenError::Chain(C::TooDeep { .. }) => CHAIN_TOO_DEEP,
        TokenError::Chain(C::InvalidName { .. } | C::InvalidLimit { .. }) => INVALID_CAPABILITY,
        TokenError::Chain(C::EmptyAgentId { .. }) => INVALID_AGENT,
        TokenError::Chain(C::EmptySubject) => INVALID_SUBJECT,
        TokenError::Chain(C::TtlOutOfRange) => TTL_OUT_OF_RANGE,
        _ => return ApiError::from(e),
    };
    ApiError::from(e).with_code(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message too long for the external signer is no `503`: the same request fails again.
    /// For a token it is the caller's to ask for less, for the audit log a server fault, and
    /// neither says how long. Every other failure of the signer is a `503` to try again.
    #[test]
    fn a_message_too_long_for_the_signer_is_not_retryable() {
        use attenuo_token::{SignerError, SignerErrorKind, TokenError};
        for kind in SignerErrorKind::ALL {
            let e = || SignerError::new("memory", kind, "5000 bytes");
            let token = ApiError::from(TokenError::Signer(e()));
            let audit = ApiError::from(attenuo_audit::AuditError::Signer(e()));
            for (got, too_large) in [
                (token, (StatusCode::BAD_REQUEST, "invalid_scope")),
                (audit, (StatusCode::INTERNAL_SERVER_ERROR, "server_error")),
            ] {
                assert!(!got.detail.contains("5000"), "{}", got.detail);
                let shown = (got.status, got.code.as_str());
                if kind == SignerErrorKind::MessageTooLarge {
                    assert_eq!(shown, too_large);
                    assert_eq!(got.stable_code(), SIGNER_MESSAGE_TOO_LARGE);
                    assert_eq!(got.retry_after, None);
                } else {
                    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
                    assert_eq!(shown, (unavailable, "temporarily_unavailable"));
                    assert_eq!(got.stable_code(), SIGNER_UNAVAILABLE);
                    assert_eq!(got.retry_after, Some(1));
                }
            }
        }
    }

    /// SR-43: a storage error (here as `AuditError` would carry it) never reaches the body.
    #[tokio::test]
    async fn internal_errors_keep_their_detail_in_the_log() {
        let e: ApiError = attenuo_audit::AuditError::Storage(
            "unable to open /var/lib/attenuo/audit.sqlite: disk I/O error".into(),
        )
        .into();
        assert_eq!(e.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(e.detail, INTERNAL_DETAIL);
        let body = axum::body::to_bytes(e.into_response().into_body(), 4096)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            !text.contains("/var/lib") && !text.contains("disk I/O"),
            "{text}"
        );
    }

    /// The `request failed` lines of `5xx` answers: the first of each status, `error` and
    /// code in a minute is an `error` line, the rest `debug`, and the next `error` line says
    /// how many were left out. A new kind of failure is written at once.
    #[test]
    fn server_error_lines_are_bounded_per_code() {
        #[derive(Clone, Default)]
        struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let w = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let limit = attenuo_core::log_limit::LogLimit::new(std::time::Duration::from_secs(60));
        let t0 = std::time::Instant::now();
        let at = |s: u64| t0 + std::time::Duration::from_secs(s);
        let busy = StatusCode::SERVICE_UNAVAILABLE;
        // A dispatcher that lives as long as the process keeps tracing's cached interest in
        // this test's events (as in the IdP tests).
        static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
        tracing::subscriber::with_default(sub, || {
            for i in 0..4 {
                log_server_error(&limit, at(i), busy, "temporarily_unavailable", "jwks", "d");
            }
            // Another code under the same `error`, and another status: lines of their own.
            log_server_error(&limit, at(4), busy, "temporarily_unavailable", "other", "d");
            log_server_error(
                &limit,
                at(5),
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "server_error",
                "d",
            );
            log_server_error(&limit, at(60), busy, "temporarily_unavailable", "jwks", "d");
        });
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let lines = |level: &str| -> Vec<&str> {
            text.lines()
                .filter(|l| l.contains(level) && l.contains("request failed"))
                .collect()
        };
        let errors = lines("ERROR");
        assert_eq!(errors.len(), 4, "{text}");
        assert!(errors[0].contains("status=503") && errors[0].contains("suppressed=0"));
        assert!(errors[1].contains("status=503"), "{}", errors[1]);
        assert!(errors[2].contains("status=500"), "{}", errors[2]);
        assert!(errors[3].contains("suppressed=3"), "{}", errors[3]);
        assert_eq!(lines("DEBUG").len(), 3, "{text}");
    }

    async fn body_of(e: ApiError) -> serde_json::Value {
        let bytes = axum::body::to_bytes(e.into_response().into_body(), 4096)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// K-8: every body carries `code`, the sub-code when there is one and `error` otherwise,
    /// and keeps `error`, `detail` and `error_description` as they were.
    #[tokio::test]
    async fn every_body_carries_the_stable_code() {
        let b = body_of(ApiError::bad_request(
            "invalid_request",
            "missing field `action`",
        ))
        .await;
        assert_eq!(
            b,
            json!({"error": "invalid_request", "code": "invalid_request",
                   "detail": "missing field `action`"})
        );
        let b = body_of(ApiError::unauthorized(REASON_TOKEN_EXPIRED, "expired")).await;
        assert_eq!(
            b,
            json!({"error": "unauthorized", "code": "token_expired", "detail": "token_expired",
                   "error_description": "token_expired"})
        );
        let b = body_of(
            ApiError::bad_request("invalid_grant", "x").with_description("audience_mismatch"),
        )
        .await;
        assert_eq!(b["error"], "invalid_grant");
        assert_eq!(b["code"], "audience_mismatch");
        assert_eq!(b["error_description"], "audience_mismatch");
        let b = body_of(ApiError::internal("disk on fire")).await;
        assert_eq!(b["code"], "server_error");
        assert_eq!(b["detail"], INTERNAL_DETAIL);
    }

    /// `with_code` changes `code` only: `error`, `detail` and the absence of
    /// `error_description` stay as they were, so a client that reads them sees no change.
    #[tokio::test]
    async fn with_code_sets_only_the_code() {
        let b = body_of(
            ApiError::bad_request("invalid_grant", "lease_revoked").with_code("lease_revoked"),
        )
        .await;
        assert_eq!(
            b,
            json!({"error": "invalid_grant", "code": "lease_revoked", "detail": "lease_revoked"})
        );
        // `with_description` sends a sub-code in both fields again.
        let b = body_of(
            ApiError::bad_request("invalid_grant", "x")
                .with_code("lease_revoked")
                .with_description("replayed"),
        )
        .await;
        assert_eq!(
            (&b["code"], &b["error_description"]),
            (&json!("replayed"), &json!("replayed"))
        );
    }

    /// A subject token that verified but expired (itself, or a hop of its chain) answers
    /// `token_expired`; any other verification failure stays `invalid_grant`. `error` and
    /// `detail` are as before.
    #[test]
    fn an_expired_subject_token_answers_token_expired() {
        use attenuo_token::TokenError;
        let e = ApiError::from(TokenError::Expired);
        assert_eq!(
            (e.status, e.code.as_str(), e.stable_code()),
            (StatusCode::BAD_REQUEST, "invalid_grant", "token_expired")
        );
        assert_eq!(e.detail, TokenError::Expired.to_string());
        assert!(e.code_only, "no error_description");
        e.debug_check();
        let hop = TokenError::Chain(attenuo_core::ChainError::HopExpired {
            index: 1,
            expires_at: "1970-01-01T00:00:00Z".into(),
        });
        assert_eq!(ApiError::from(hop).stable_code(), "token_expired");
        let e = ApiError::from(TokenError::InvalidSignature);
        assert_eq!(e.stable_code(), "invalid_grant");
        e.debug_check();
    }

    /// A refused mint names the request's fault in `code` and keeps status, `error` and
    /// `detail` of the plain mapping, with no `error_description`; anything else maps as
    /// before.
    #[test]
    fn a_refused_mint_names_its_reason_in_code() {
        use attenuo_core::{AttenuationError, ChainError as C, NameError, NameKind};
        use attenuo_token::TokenError as T;
        type Case = (fn() -> T, &'static str, &'static str);
        let cases: [Case; 7] = [
            (
                || {
                    T::Chain(C::AttenuationViolated {
                        index: 1,
                        parent: 0,
                        source: AttenuationError::Empty,
                    })
                },
                "invalid_scope",
                SCOPE_EXCEEDS_PARENT,
            ),
            (
                || T::Chain(C::TooDeep { depth: 9, max: 8 }),
                "invalid_scope",
                CHAIN_TOO_DEEP,
            ),
            (
                || {
                    T::Chain(C::InvalidName {
                        index: 1,
                        source: NameError::Empty {
                            kind: NameKind::Server,
                        },
                    })
                },
                "invalid_grant",
                INVALID_CAPABILITY,
            ),
            (
                || {
                    T::Chain(C::InvalidLimit {
                        index: 1,
                        source: attenuo_core::limits::LimitError {
                            capability: "github:x".into(),
                            kind: attenuo_core::LimitKind::Calls,
                            detail: "x".into(),
                        },
                    })
                },
                "invalid_grant",
                INVALID_CAPABILITY,
            ),
            (
                || T::Chain(C::EmptyAgentId { index: 1 }),
                "invalid_grant",
                INVALID_AGENT,
            ),
            (
                || T::Chain(C::EmptySubject),
                "invalid_grant",
                INVALID_SUBJECT,
            ),
            (
                || T::Chain(C::TtlOutOfRange),
                "invalid_grant",
                TTL_OUT_OF_RANGE,
            ),
        ];
        for (make, error, code) in cases {
            let plain = ApiError::from(make());
            let got = mint_refusal(make());
            assert_eq!(
                (got.status, got.code.as_str(), got.stable_code()),
                (StatusCode::BAD_REQUEST, error, code),
                "{}",
                got.detail
            );
            assert_eq!(got, plain.with_code(code));
            got.debug_check();
        }
        // Not one of these: exactly as `From`.
        for make in [
            || T::ActorNotPermitted("x".into()),
            || T::Expired,
            || T::InvalidSignature,
            || T::Chain(C::NoHops),
            || T::Key("x".into()),
        ] {
            assert_eq!(mint_refusal(make()), ApiError::from(make()));
        }
    }

    /// Debug builds refuse to send a code the table does not list, or lists with another
    /// status or `error`, so a route test that reaches one fails.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "is not in ERROR_CODES")]
    fn an_unlisted_code_panics_in_debug_builds() {
        ApiError::bad_request("no_such_code", "x").debug_check();
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "is not in ERROR_CODES")]
    fn a_listed_code_with_another_status_panics_in_debug_builds() {
        ApiError::new(StatusCode::CONFLICT, "not_found", "x").debug_check();
    }

    /// Every `AuditError` and the token errors map to codes of the table.
    #[test]
    fn mapped_errors_are_in_the_table() {
        for e in one_of_each_audit_error() {
            ApiError::from(e).debug_check();
        }
    }

    /// One value of every `AuditError` variant.
    fn one_of_each_audit_error() -> Vec<attenuo_audit::AuditError> {
        use attenuo_audit::AuditError as E;
        let parse = time::OffsetDateTime::parse(
            "not a time",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap_err();
        vec![
            E::from(rusqlite::Error::QueryReturnedNoRows),
            E::Serde(serde_json::from_str::<serde_json::Value>("{").unwrap_err()),
            E::TimeFormat(time::error::Format::InvalidComponent("offset")),
            E::TimeParse(parse),
            E::Storage("disk I/O error".into()),
            E::Poisoned,
            E::Corrupt {
                seq: 7,
                detail: "bad json".into(),
            },
            E::Export("line 3".into()),
            E::NoCheckpointSigner,
            E::Jwks("no keys".into()),
            E::UnknownLease("l1".into()),
            E::LeaseRevoked("l1".into()),
            E::BindingConflict("l1".into()),
            E::UnknownApproval("a1".into()),
            E::ApprovalNotPending {
                id: "a1".into(),
                state: "granted",
            },
            E::ApprovalExpired("a1".into()),
            E::UnknownCharge("d1".into()),
            E::ChargeRefunded("d1".into()),
            E::TooManyPendingApprovals {
                chain_id: "l1".into(),
                max: 32,
            },
            E::Fenced {
                lock: "/var/lib/attenuo/audit.sqlite.lock".into(),
                holder: Some(42),
            },
            E::Overloaded("the audit writer's queue is full"),
            E::PruneRefused {
                guard: attenuo_audit::PruneGuard::TooRecent,
                detail: "the entry at 20 is too recent".into(),
            },
            E::SchemaTooNew {
                found: 2,
                supported: 1,
            },
            E::NetworkFilesystem {
                dir: "/mnt/nfs/attenuo".into(),
                fs: "nfs",
            },
            E::Signer(attenuo_token::SignerError::new(
                "vault",
                attenuo_token::SignerErrorKind::Timeout,
                "no answer within 2000 ms",
            )),
            E::SignerLatched { seq: 7 },
            E::OutcomeUnknown { found: false },
            E::SingleWriterLatched {
                expected: 7,
                found: 8,
            },
            E::LeaderFenced { epoch: Some(3) },
            E::NotLeader { epoch: None },
            E::RollbackDetected("the audit head moved back".into()),
            E::ReplicationRefused("synchronous_commit is off".into()),
            E::Unstorable("U+0000".into()),
            E::HeldByOtherTenant("l1".into()),
            E::ChainNotServed("a prune of the chain of tenant `acme`".into()),
            E::KeyOfAnotherChain("the key `k` is a key of the store's own chain".into()),
            E::TenantQuotaExceeded {
                tenant: "acme".into(),
                quota: attenuo_audit::QuotaKind::LiveLeases,
                max: 3,
            },
            E::FormatGate {
                needed: 2,
                min_reader_version: 1,
            },
            E::Tenancy {
                code: "tenancy_marker_mismatch",
                detail: "the marker names other records".into(),
            },
            E::Sealing {
                kind: attenuo_audit::SealingFault::Refused,
                detail: "hop_limits.limits: the envelope names key `dek-7`".into(),
            },
            E::RevokedInPart {
                recorded: Vec::new(),
                unrecorded: Vec::new(),
                error: Box::new(E::Sealing {
                    kind: attenuo_audit::SealingFault::Refused,
                    detail: "index key `ix-7`".into(),
                }),
            },
            E::SessionsEndedInPart {
                ended: attenuo_audit::ConsoleRevoke::default(),
                error: Box::new(E::Sealing {
                    kind: attenuo_audit::SealingFault::Refused,
                    detail: "index key `ix-7`".into(),
                }),
            },
            E::ConnectionsDeletedInPart {
                deleted: vec![attenuo_audit::DeletedConnection {
                    id: "0".repeat(32),
                    provider: "github".into(),
                    state: attenuo_audit::ConnectionState::Connected,
                }],
                left: Some(2),
                error: Box::new(E::Sealing {
                    kind: attenuo_audit::SealingFault::Refused,
                    detail: "index key `ix-7`".into(),
                }),
            },
        ]
    }

    /// A tenant at its share of the audit writer (or of the store's connections, or whose
    /// quota's lock was busy) is answered `503` `overloaded` with `Retry-After`, as the
    /// in-flight cap answers; the writer's own full queue stays a `500`.
    #[test]
    fn a_full_writer_share_is_an_overload_and_a_full_queue_a_fault() {
        use attenuo_audit::AuditError as E;
        let share = ApiError::from(E::Overloaded(attenuo_audit::SHARE_FULL));
        assert_eq!(share.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(share.stable_code(), crate::limits::OVERLOADED);
        assert_eq!(share.detail, crate::limits::OVERLOADED_DETAIL);
        let resp = share.into_response();
        assert_eq!(resp.headers()[axum::http::header::RETRY_AFTER], "1");
        let conns = ApiError::from(E::Overloaded(attenuo_audit::CONNECTIONS_FULL));
        assert_eq!(conns.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(conns.stable_code(), crate::limits::OVERLOADED);
        // A write that waited too long for the lock of its tenant's quota (Postgres).
        let quota = ApiError::from(E::Overloaded(attenuo_audit::QUOTA_BUSY));
        assert_eq!(quota.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(quota.stable_code(), crate::limits::OVERLOADED);
        // A change of the console's accounts that waited too long for the others (Postgres).
        let accounts = ApiError::from(E::Overloaded(attenuo_audit::ACCOUNTS_BUSY));
        assert_eq!(accounts.stable_code(), crate::limits::OVERLOADED);
        assert_eq!(accounts.retry_after, Some(1));
        let queue = ApiError::from(E::Overloaded("the audit writer's queue is full"));
        assert_eq!(queue.status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// The keys of sealed values out of reach is a `503` to retry, keys that were withdrawn a
    /// `410`, and a value or key that may not be used a `500`. The cause (a table, a column, a
    /// key id) stays in the log in each case. A token request is told of withdrawn keys as of
    /// keys out of reach.
    #[test]
    fn a_sealing_fault_is_told_by_what_it_is() {
        use attenuo_audit::SealingFault as F;
        let answer = |kind| {
            ApiError::from(attenuo_audit::AuditError::Sealing {
                kind,
                detail: "approvals.arguments: key `dek-7`".into(),
            })
        };
        let out = answer(F::Unavailable);
        out.debug_check();
        assert_eq!(out.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(out.code, "temporarily_unavailable");
        assert_eq!(out.stable_code(), "encryption_key_unavailable");
        assert_eq!(out.detail, SEALING_UNAVAILABLE_DETAIL);
        // A token request has spent its credential.
        assert!(!out.detail.contains("nothing was changed"));
        let resp = out.into_response();
        assert_eq!(resp.headers()[axum::http::header::RETRY_AFTER], "5");
        let gone = answer(F::Withdrawn);
        gone.debug_check();
        assert_eq!(gone.status, StatusCode::GONE);
        assert_eq!(gone.code, "encryption_key_withdrawn");
        assert_eq!(gone.stable_code(), "encryption_key_withdrawn");
        assert_eq!(gone.detail, SEALING_WITHDRAWN_DETAIL);
        let got = answer(F::Refused);
        got.debug_check();
        assert_eq!(got.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(got.code, "server_error");
        assert_eq!(got.detail, INTERNAL_DETAIL);

        let of_token = |kind| {
            let e = ApiError::of_token_request(attenuo_audit::AuditError::Sealing {
                kind,
                detail: "leases: key `dek-7`".into(),
            });
            e.debug_check();
            (e.status, e.stable_code().to_owned())
        };
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        for kind in [F::Unavailable, F::Withdrawn] {
            let want = (unavailable, "encryption_key_unavailable".to_owned());
            assert_eq!(of_token(kind), want, "{kind:?}");
        }
        assert_eq!(of_token(F::Refused).0, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// A revocation by user that fails for a key says whether leases may have been revoked, under
    /// the status of its kind. The cause stays in the log. Any other error is answered as ever.
    #[test]
    fn a_revocation_by_user_that_fails_for_a_key_says_what_was_revoked() {
        use attenuo_audit::{AuditError as E, LeaseSelector, SealingFault as F};
        let user = LeaseSelector::Subject("alice".into());
        let run = LeaseSelector::Chain(attenuo_core::LeaseId("run".into()));
        for (kind, status, code) in [
            (
                F::Unavailable,
                StatusCode::SERVICE_UNAVAILABLE,
                "encryption_key_unavailable",
            ),
            (F::Withdrawn, StatusCode::GONE, "encryption_key_withdrawn"),
            (
                F::Refused,
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
            ),
        ] {
            let e = || E::Sealing {
                kind,
                detail: "index key `ix-7`".into(),
            };
            for (e, detail) in [
                (e(), REVOKED_NOTHING_DETAIL),
                (
                    e().after_a_revocation(Vec::new(), Vec::new()),
                    REVOKED_IN_PART_DETAIL,
                ),
            ] {
                let got = revocation_failed(&user, e);
                got.debug_check();
                assert_eq!((got.status, got.stable_code()), (status, code), "{kind:?}");
                assert_eq!(got.detail, detail, "{kind:?}");
                assert!(got.detail.contains("send the same call again"));
            }
            assert_ne!(revocation_failed(&run, e()).detail, REVOKED_NOTHING_DETAIL);
        }
        let other = || E::Storage("the disk is full".into());
        for e in [other(), other().after_a_revocation(Vec::new(), Vec::new())] {
            assert_eq!(revocation_failed(&user, e).detail, INTERNAL_DETAIL);
        }
    }

    /// Only a store fault answers 500: every domain refusal of the lease store has a 4xx, so a
    /// route's `?` on one cannot turn it into "internal error". The match below has no
    /// wildcard: a new variant does not compile here until it is classed as a fault or a
    /// refusal, and added to [`one_of_each_audit_error`] (the test checks that every
    /// variant appears there exactly once).
    #[test]
    fn only_store_faults_answer_500() {
        use attenuo_audit::AuditError as E;
        // (position in declaration order, is a store fault)
        fn class(e: &E) -> (usize, bool) {
            match e {
                E::Database(_) => (0, true),
                E::Serde(_) => (1, true),
                E::TimeFormat(_) => (2, true),
                E::TimeParse(_) => (3, true),
                E::Storage(_) => (4, true),
                E::Poisoned => (5, true),
                E::Corrupt { .. } => (6, true),
                E::Export(_) => (7, true),
                E::NoCheckpointSigner => (8, true),
                E::Jwks(_) => (9, true),
                E::UnknownLease(_) => (10, false),
                E::LeaseRevoked(_) => (11, false),
                // Bound once, at issuance, to a lease id the server just made.
                E::BindingConflict(_) => (12, true),
                E::UnknownApproval(_) => (13, false),
                E::ApprovalNotPending { .. } => (14, false),
                E::ApprovalExpired(_) => (15, false),
                E::UnknownCharge(_) => (16, false),
                E::ChargeRefunded(_) => (17, false),
                E::TooManyPendingApprovals { .. } => (18, false),
                E::Fenced { .. } => (19, true),
                E::Overloaded(_) => (20, true),
                E::PruneRefused { .. } => (21, false),
                // Only at start-up, which it stops.
                E::SchemaTooNew { .. } => (22, true),
                // Only at start-up, which it stops.
                E::NetworkFilesystem { .. } => (23, true),
                // Neither: a 503 to retry (below).
                E::Signer(_) => (24, false),
                // A 500 with its own code and a fixed detail (below).
                E::SignerLatched { .. } => (25, true),
                // A 500 with its own code and a fixed detail (below).
                E::OutcomeUnknown { .. } => (26, true),
                // A 500 with its own code and a fixed detail (below).
                E::SingleWriterLatched { .. } => (27, true),
                // Neither: a 503 `not_leader`, so the client goes to the leader (below).
                E::LeaderFenced { .. } => (28, false),
                E::NotLeader { .. } => (29, false),
                // Neither: a 503 `audit_rollback_detected` (below).
                E::RollbackDetected(_) => (30, false),
                // Neither: a 503 `not_leader` (below).
                E::ReplicationRefused(_) => (31, false),
                // A 500: nothing was written, and the request cannot be recorded as it is.
                E::Unstorable(_) => (32, true),
                // A 500 with no detail: ids are server-made, and the answer must not say that
                // another tenant holds one.
                E::HeldByOtherTenant(_) => (33, true),
                // A 500 with no detail: what a tenant's audit chain does not serve yet is
                // refused, and no route asks for it, so reaching the store with it is a fault.
                E::ChainNotServed(_) => (34, true),
                // A 500 with no detail: the server refuses such a key first
                // (`tenant_key_shared`), so reaching the store with one is a fault.
                E::KeyOfAnotherChain(_) => (35, true),
                // A 429 naming the cap: a tenant at its quota.
                E::TenantQuotaExceeded { .. } => (36, false),
                // A record of a later format on a store whose gate was not raised: the
                // server's own fault.
                E::FormatGate { .. } => (37, true),
                // Read at a start and at a takeover only, which it stops.
                E::Tenancy { .. } => (38, true),
                // A fault, but for `Unavailable`, a 503 to retry, and `Withdrawn`, a 410
                // (`a_sealing_fault_is_told_by_what_it_is`).
                E::Sealing { .. } => (39, true),
                // As the error it holds, with a fixed detail for a key (below, and
                // `a_revocation_by_user_that_fails_for_a_key_says_what_was_revoked`).
                E::RevokedInPart { .. } => (40, true),
                // As the error it holds.
                E::SessionsEndedInPart { .. } => (41, true),
                // As the error it holds.
                E::ConnectionsDeletedInPart { .. } => (42, true),
            }
        }
        let all = one_of_each_audit_error();
        let positions: Vec<usize> = all.iter().map(|e| class(e).0).collect();
        assert_eq!(
            positions,
            (0..all.len()).collect::<Vec<_>>(),
            "one_of_each_audit_error must list every variant once, in declaration order"
        );
        for e in all {
            let (_, fault) = class(&e);
            let name = format!("{e:?}");
            let signer = matches!(e, E::Signer(_));
            let latched = matches!(e, E::SignerLatched { .. });
            let unknown = matches!(e, E::OutcomeUnknown { .. });
            let single = matches!(e, E::SingleWriterLatched { .. });
            let in_part = matches!(e, E::RevokedInPart { .. });
            let not_leader = matches!(
                e,
                E::LeaderFenced { .. } | E::NotLeader { .. } | E::ReplicationRefused(_)
            );
            let rollback = matches!(e, E::RollbackDetected(_));
            let got = ApiError::from(e);
            if rollback {
                // Plan PR 8: no reason in the answer, only the fixed detail.
                assert_eq!(got.status, StatusCode::SERVICE_UNAVAILABLE, "{name}");
                assert_eq!(
                    got.stable_code(),
                    crate::cluster::ROLLBACK_DETECTED,
                    "{name}"
                );
                assert_eq!(
                    got.detail,
                    crate::cluster::ROLLBACK_DETECTED_DETAIL,
                    "{name}"
                );
                continue;
            }
            if not_leader {
                // ADR-0037 section 2: this node does not lead; no epoch in the answer.
                assert_eq!(got.status, StatusCode::SERVICE_UNAVAILABLE, "{name}");
                assert_eq!(got.stable_code(), crate::cluster::NOT_LEADER, "{name}");
                assert_eq!(got.detail, crate::cluster::NOT_LEADER_DETAIL, "{name}");
                continue;
            }
            if in_part {
                assert_eq!(got.status, StatusCode::INTERNAL_SERVER_ERROR, "{name}");
                assert_eq!(got.stable_code(), "server_error", "{name}");
                assert_eq!(got.detail, REVOKED_IN_PART_DETAIL, "{name}");
                continue;
            }
            if single {
                assert_eq!(got.status, StatusCode::INTERNAL_SERVER_ERROR, "{name}");
                assert_eq!(got.stable_code(), "audit_single_writer_latched", "{name}");
                assert_eq!(got.detail, AUDIT_SINGLE_WRITER_LATCHED_DETAIL, "{name}");
                assert!(
                    !got.detail.contains('7') && !got.detail.contains('8'),
                    "{name}: {}",
                    got.detail
                );
                continue;
            }
            if unknown {
                assert_eq!(got.status, StatusCode::INTERNAL_SERVER_ERROR, "{name}");
                assert_eq!(got.stable_code(), "audit_outcome_unknown", "{name}");
                assert_eq!(got.detail, AUDIT_OUTCOME_UNKNOWN_DETAIL, "{name}");
                continue;
            }
            if latched {
                assert_eq!(got.status, StatusCode::INTERNAL_SERVER_ERROR, "{name}");
                assert_eq!(got.stable_code(), "audit_signer_latched", "{name}");
                assert_eq!(got.detail, AUDIT_SIGNER_LATCHED_DETAIL, "{name}");
                assert!(!got.detail.contains('7'), "{name}: {}", got.detail);
                continue;
            }
            if signer {
                // The external signer (ADR-0035): a 503 to retry, with no detail of its own.
                assert_eq!(got.status, StatusCode::SERVICE_UNAVAILABLE, "{name}");
                assert_eq!(got.stable_code(), SIGNER_UNAVAILABLE, "{name}");
                assert_eq!(got.retry_after, Some(1), "{name}");
                assert!(!got.detail.contains("2000 ms"), "{name}: {}", got.detail);
                continue;
            }
            if fault {
                assert_eq!(got.status, StatusCode::INTERNAL_SERVER_ERROR, "{name}");
                assert_eq!(got.code, "server_error", "{name}");
                assert_eq!(got.detail, INTERNAL_DETAIL, "{name}");
            } else {
                assert!(got.status.is_client_error(), "{name}: {}", got.status);
                assert_ne!(got.detail, INTERNAL_DETAIL, "{name}");
            }
        }
    }

    /// Every `AuditError` variant has one status, one `error` code and, for a 500, no detail
    /// of its own (SR-43). The route tests pin the same answers end to end.
    #[test]
    fn every_audit_error_has_one_answer() {
        use attenuo_audit::AuditError as E;
        use StatusCode as S;
        let parse = time::OffsetDateTime::parse(
            "not a time",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap_err();
        let serde = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        let cases: Vec<(E, S, &str, Option<&str>)> = vec![
            (
                E::UnknownLease("l1".into()),
                S::NOT_FOUND,
                "not_found",
                Some("unknown lease `l1`"),
            ),
            (
                E::UnknownApproval("a1".into()),
                S::NOT_FOUND,
                "not_found",
                Some("unknown approval `a1`"),
            ),
            (
                E::UnknownCharge("d1".into()),
                S::NOT_FOUND,
                "not_found",
                Some("no budget charge is recorded for decision `d1`"),
            ),
            (
                E::ApprovalNotPending {
                    id: "a1".into(),
                    state: "granted",
                },
                S::CONFLICT,
                "approval_not_pending",
                Some("the approval is already granted"),
            ),
            (
                E::ApprovalExpired("a1".into()),
                S::CONFLICT,
                "approval_expired",
                Some("the approval, or the lease it is bound to, has expired"),
            ),
            (
                E::LeaseRevoked("l1".into()),
                S::CONFLICT,
                "lease_revoked",
                Some("the lease the approval is bound to has been revoked"),
            ),
            (
                E::ChargeRefunded("d1".into()),
                S::CONFLICT,
                "already_refunded",
                Some("the charge of decision `d1` was already refunded"),
            ),
            (
                E::TooManyPendingApprovals {
                    chain_id: "l1".into(),
                    max: 32,
                },
                S::TOO_MANY_REQUESTS,
                "too_many_pending_approvals",
                Some("the run already has 32 pending approvals"),
            ),
            (
                E::TenantQuotaExceeded {
                    tenant: "acme".into(),
                    quota: attenuo_audit::QuotaKind::PendingApprovals,
                    max: 5,
                },
                S::TOO_MANY_REQUESTS,
                "tenant_quota_exceeded",
                Some("the tenant already holds 5 pending approvals (max_pending_approvals); nothing was written"),
            ),
            (
                E::from(rusqlite::Error::QueryReturnedNoRows),
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (
                E::Serde(serde),
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (
                E::TimeFormat(time::error::Format::InvalidComponent("offset")),
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (
                E::TimeParse(parse),
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (
                E::Storage("/var/lib/attenuo/audit.db: disk I/O error".into()),
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (E::Poisoned, S::INTERNAL_SERVER_ERROR, "server_error", None),
            (
                E::Corrupt {
                    seq: 7,
                    detail: "bad json".into(),
                },
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (
                E::Export("line 3".into()),
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (
                E::NoCheckpointSigner,
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (
                E::Jwks("no keys".into()),
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (
                E::BindingConflict("l1".into()),
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (
                E::HeldByOtherTenant("l1".into()),
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (
                E::ChainNotServed("a prune of the chain of tenant `acme`".into()),
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (
                E::KeyOfAnotherChain("the key `k` is a key of the store's own chain".into()),
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (
                E::FormatGate {
                    needed: 2,
                    min_reader_version: 1,
                },
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (
                E::Tenancy {
                    code: "tenancy_marker_mismatch",
                    detail: "the marker names other records".into(),
                },
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
            (
                E::Sealing {
                    kind: attenuo_audit::SealingFault::Withdrawn,
                    detail: "approvals.arguments: key `dek-7`".into(),
                },
                S::GONE,
                "encryption_key_withdrawn",
                Some(SEALING_WITHDRAWN_DETAIL),
            ),
            (
                E::RevokedInPart {
                    recorded: Vec::new(),
                unrecorded: Vec::new(),
                    error: Box::new(E::Storage("the disk is full".into())),
                },
                S::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ),
        ];
        // One case per variant (the `From` match lists them all, so a new one fails to compile
        // there first).
        assert_eq!(cases.len(), 27);
        for (e, status, code, detail) in cases {
            let name = format!("{e:?}");
            let got = ApiError::from(e);
            assert_eq!(got.status, status, "{name}");
            assert_eq!(got.code, code, "{name}");
            assert_eq!(got.detail, detail.unwrap_or(INTERNAL_DETAIL), "{name}");
            assert_eq!(got.description, None, "{name}");
        }
    }
}
