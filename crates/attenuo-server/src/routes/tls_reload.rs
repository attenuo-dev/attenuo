//! `POST /admin/tls/reload`: put a renewed server certificate of `[server.tls]` in force without
//! a restart. What a reload reads, checks and changes is in the private `tls` module.

use std::sync::Arc;

use attenuo_core::Decision;
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde_json::{json, Value};

use super::{audit_admin, not_audited, REASON_ADMIN_ACTION};
use crate::error::ApiError;
use crate::operators::AdminIdentity;
use crate::state::AppState;
use crate::tls::{LoadError, Problem, ServerTls};

/// The audit record's tool.
const TOOL: &str = "admin.tls.reload";

/// `POST /admin/tls/reload`: read `[server.tls] cert_pem_path` and `key_pem_path` again (the
/// paths read at startup; a reload never re-reads the config file), check them as startup
/// does and also check the chain's size, that the first certificate is not a CA, and its
/// dates, append the audit record, then put the new certificate chain and key in force for
/// every connection accepted from then on. Connections that are already open
/// keep the certificate they were made with. TLS 1.3 only, ALPN `http/1.1`, no session
/// resumption and `client_certificates` stay as they were: they come from the code and the
/// startup settings, never from the files.
///
/// The request takes no body (one is ignored). Answers `changed` (whether the first
/// certificate differs from the one it replaces), `certificate_sha256` and
/// `previous_certificate_sha256` (SHA-256 of each first certificate's DER, hex), `not_before`
/// and `not_after` of the new one (RFC 3339), `chain_length`, and the id of the audit record.
/// Never a key, a file's content or a path.
///
/// # Errors
///
/// Nothing changes on any error: the certificate in force keeps serving. 409
/// `reload_unavailable` without `[server.tls]`; 422 `tls_file_unreadable` (a file cannot be
/// read, is not a regular file, is too large, or the key file's owner or mode is refused), 422
/// `tls_file_invalid` (empty, no certificate or key, not PEM, a key in the certificate file,
/// more than one key, a key or certificate that cannot be used, undated, a CA first
/// certificate, more than 10 certificates or more than 64 KiB of DER), 422
/// `tls_key_mismatch` (the key does not belong to the first certificate), 422
/// `tls_certificate_expired` and 422 `tls_certificate_not_yet_valid`. The message names the
/// setting and the problem, never the path or the content. The 422s are audited as a `deny`
/// and counted as `failed` in `tls_certificate_reloads_total`; the 409 is neither. When the
/// audit record of a reload that passed every check cannot be appended, nothing is swapped:
/// 503 `admin_action_not_audited`, counted as `failed`.
pub async fn reload_tls(
    State(state): State<Arc<AppState>>,
    Extension(who): Extension<AdminIdentity>,
) -> Result<Json<Value>, ApiError> {
    let Some(tls) = state.main_tls.clone() else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "reload_unavailable",
            "[server.tls] is not configured: the main listener speaks plain HTTP, so there is \
             no certificate to reload",
        ));
    };
    // One reload at a time. A request that waits here holds no thread, and is dropped with
    // its connection when the client goes away.
    let guard = Arc::clone(&tls.reloading).lock_owned().await;
    // From here the whole reload, from reading the files to the swap and its audit record, is
    // one task on the blocking pool that owns the lock. Once started, it runs to its end even
    // when this handler is dropped (the client went away, the request deadline): a
    // certificate is never put in force without its audit record, and the lock is never
    // released half way.
    state
        .blocking(move |state| {
            let _reloading = guard;
            reload(state, &tls, &who)
        })
        .await
}

/// The reload itself, on the blocking pool, with `tls.reloading` held. The audit record is
/// appended before the swap: when it cannot be appended, nothing is swapped (fail closed) and
/// the answer is the audit error.
fn reload(state: &AppState, tls: &ServerTls, who: &AdminIdentity) -> Result<Json<Value>, ApiError> {
    // Taken under the lock, so a reload that waited checks the dates at the time it reads.
    let now = state.now();
    let section = tls.section();
    let mut args = json!({
        "cert_pem_path": section.cert_pem_path,
        "key_pem_path": section.key_pem_path,
    });
    // Only a reload swaps, and reloads hold the lock: this stays the material in force until
    // the swap below.
    let previous_certificate_sha256 = tls.current().leaf_sha256_hex();
    let new = match tls.read_new(now) {
        Ok(new) => new,
        Err(e) => {
            state.metrics.tls_reload(false);
            let refusal = refusal(&e);
            let code = refusal.stable_code().to_string();
            tracing::warn!(code, detail = %e.reload_message(), "TLS certificate reload refused");
            args["previous_certificate_sha256"] = json!(previous_certificate_sha256);
            let _ = audit_admin(
                state,
                who,
                TOOL,
                Decision::Deny,
                &code,
                Vec::new(),
                args,
                now,
            )
            .inspect_err(
                |e| tracing::error!(error = ?e.detail, "failed TLS reload was not audited"),
            );
            return Err(refusal);
        }
    };
    let certificate_sha256 = new.leaf_sha256_hex();
    let (not_before, not_after) = new
        .validity
        .map(|(b, a)| (crate::tls::rfc3339(b), crate::tls::rfc3339(a)))
        .unwrap_or_default();
    let changed = certificate_sha256 != previous_certificate_sha256;
    let summary = json!({
        "changed": changed,
        "certificate_sha256": certificate_sha256,
        "previous_certificate_sha256": previous_certificate_sha256,
        "not_before": not_before,
        "not_after": not_after,
        "chain_length": new.chain_len,
    });
    for (k, v) in summary.as_object().into_iter().flatten() {
        args[k] = v.clone();
    }
    // No record for work whose term is not the one served (see `Leadership::may_change`);
    // checked again at the swap.
    state.leadership.may_change()?;
    // On a leader on Postgres, the digests in force first.
    let in_force =
        crate::cluster_status::record_change(state, "tls", certificate_sha256.clone(), None)?;
    // Audit first: no record, no swap.
    let audit_id = audit_admin(
        state,
        who,
        TOOL,
        Decision::Allow,
        REASON_ADMIN_ACTION,
        Vec::new(),
        args,
        now,
    )
    .map_err(|e| {
        state.metrics.tls_reload(false);
        tracing::error!(
            error = ?e.detail,
            "TLS certificate reload not audited; the certificate in force is unchanged"
        );
        not_audited(TOOL, &e)
    })?;
    let not_after_unix = new.not_after_unix();
    // Only while the request's term is the one served (see `change_memory`).
    state.leadership.change_memory(|c| tls.swap(new, c))?;
    if let Some(w) = in_force {
        w.done();
    }
    state.metrics.tls_certificate_not_after(not_after_unix);
    state.metrics.tls_reload(true);
    tracing::info!(
        changed,
        certificate_sha256,
        previous_certificate_sha256,
        not_after,
        chain_length = summary["chain_length"].as_u64(),
        "TLS certificate reloaded; new connections use it"
    );
    let mut body = summary;
    body["audit_id"] = json!(audit_id);
    Ok(Json(body))
}

/// The answer to a refused reload: 422 with the code of the problem, and a detail that names
/// the setting and the problem, never the path or a file's content.
fn refusal(e: &LoadError) -> ApiError {
    let detail = format!(
        "{}; the certificate in force is unchanged",
        e.reload_message()
    );
    match e.problem {
        Problem::Unreadable => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tls_file_unreadable",
            detail,
        ),
        Problem::Invalid => {
            ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "tls_file_invalid", detail)
        }
        Problem::KeyMismatch => {
            ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "tls_key_mismatch", detail)
        }
        Problem::Expired => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tls_certificate_expired",
            detail,
        ),
        Problem::NotYetValid => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tls_certificate_not_yet_valid",
            detail,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::Setting;

    /// Every problem has its own code, registered as a 422.
    #[test]
    fn problems_have_distinct_registered_codes() {
        let all = [
            Problem::Unreadable,
            Problem::Invalid,
            Problem::KeyMismatch,
            Problem::Expired,
            Problem::NotYetValid,
        ];
        let mut codes = std::collections::BTreeSet::new();
        for problem in all {
            let e = LoadError {
                problem,
                setting: Setting::Cert,
                why: "why".into(),
            };
            let r = refusal(&e);
            let code = r.stable_code().to_string();
            let entry = attenuo_core::error_codes::lookup(&code)
                .unwrap_or_else(|| panic!("{code} is not in ERROR_CODES"));
            assert_eq!(entry.rest.len(), 1, "{code}");
            assert_eq!(entry.rest[0].status, 422, "{code}");
            assert_eq!(entry.rest[0].error, code, "{code}");
            codes.insert(code);
        }
        assert_eq!(codes.len(), all.len());
    }
}
