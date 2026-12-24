//! `POST /admin/tls/reload`: put a renewed certificate of `[server.tls]` (the main listener), of
//! `[admin_ui.tls]` (the console listener) and of `[admin_ui.scim.tls]` (the identity
//! provider's listener) in force without a restart. What a reload
//! reads, checks and changes is in the private `tls` module.

use std::sync::Arc;

use attenuo_core::Decision;
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde_json::{json, Value};

use super::{audit_platform, not_audited, REASON_ADMIN_ACTION};
use crate::error::ApiError;
use crate::operators::AdminIdentity;
use crate::reload_reads::READ_LIMIT;
use crate::state::AppState;
use crate::tenant::TenantCtx;
use crate::tls::{LoadError, Material, Problem, ServerTls, Setting};

/// The audit record's tool.
const TOOL: &str = "admin.tls.reload";

/// The member of the answer and of the audit record's arguments that describes the console
/// listener's certificate (`[admin_ui.tls]`).
const CONSOLE: &str = "admin_ui";

/// The same for the identity provider's listener (`[admin_ui.scim.tls]`).
const SCIM: &str = "admin_ui_scim";

/// `POST /admin/tls/reload`: read `cert_pem_path` and `key_pem_path` of `[server.tls]`, of
/// `[admin_ui.tls]` and of `[admin_ui.scim.tls]` again (each section that is in force; the paths
/// read at startup, a reload never re-reads the config file), check them as startup does and also
/// check each chain's size, that its first certificate is not a CA, and its dates, append one
/// audit record, then put every new certificate chain and key in force for every connection
/// accepted from then on. All or nothing: when any file is refused, no listener's certificate
/// changes. Connections that are already open keep the certificate they were made with. TLS 1.3
/// only, ALPN `http/1.1`, no session resumption and `client_certificates` stay as they were: they
/// come from the code and the startup settings, never from the files.
///
/// The request takes no body (one is ignored). With `[server.tls]` the answer has, for the
/// main listener: `changed` (whether the first certificate differs from the one it replaces),
/// `certificate_sha256` and `previous_certificate_sha256` (SHA-256 of each first
/// certificate's DER, hex), `not_before` and `not_after` of the new one (RFC 3339) and
/// `chain_length`. With `[admin_ui.tls]` it also has `admin_ui`, an object with the same
/// members for the console listener, and with `[admin_ui.scim.tls]` `admin_ui_scim`, the same
/// for the identity provider's listener. Always the id of the audit record (`audit_id`). Never a
/// key, a file's content or a path. The audit record's arguments hold the same, with each
/// section's paths.
///
/// # Errors
///
/// Nothing changes on any error: every certificate in force keeps serving. 409
/// `reload_unavailable` with none of the sections; 422 `tls_file_unreadable` (a file cannot be
/// read, is not a regular file, is too large, or the key file's owner or mode is refused; or
/// the files of all sections were not read within 10 s), 422
/// `tls_file_invalid` (empty, no certificate or key, not PEM, a key in the certificate file,
/// more than one key, a key or certificate that cannot be used, undated, a CA first
/// certificate, more than 10 certificates or more than 64 KiB of DER), 422
/// `tls_key_mismatch` (the key does not belong to the first certificate), 422
/// `tls_certificate_expired` and 422 `tls_certificate_not_yet_valid`. The message names the
/// section, the setting and the problem, never the path or the content. The 422s are audited
/// as a `deny` (the arguments name the refused section in `refused_section`) and counted as
/// `failed` in `tls_certificate_reloads_total`; the 409 is neither. When the audit record of
/// a reload that passed every check cannot be appended, nothing is swapped: 503
/// `admin_action_not_audited`, counted as `failed`.
///
/// Its record goes to the platform's chain: the platform chain once the store is enabled for
/// tenancy, the default chain with tenancy off (ADR-0039 section 6). `tenant` is the route's
/// context, the default tenant; the record is not its.
pub async fn reload_tls(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Extension(who): Extension<AdminIdentity>,
) -> Result<Json<Value>, ApiError> {
    let _ = tenant;
    let main = state.main_tls.clone();
    let others: Vec<(&'static str, Arc<ServerTls>)> =
        [(CONSOLE, &state.console_tls), (SCIM, &state.scim_tls)]
            .into_iter()
            .filter_map(|(member, tls)| Some((member, Arc::clone(tls.as_ref()?))))
            .collect();
    if main.is_none() && others.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "reload_unavailable",
            "none of [server.tls], [admin_ui.tls] and [admin_ui.scim.tls] is configured: the \
             listeners speak plain HTTP, so there is no certificate to reload",
        ));
    }
    // One reload at a time: the main listener's lock, then the console's, then the identity
    // provider's, always in that order. A request that waits here holds no thread, and is
    // dropped with its connection when the client goes away.
    let mut guards = Vec::new();
    for tls in main.iter().chain(others.iter().map(|(_, tls)| tls)) {
        guards.push(Arc::clone(&tls.reloading).lock_owned().await);
    }
    // Taken under the locks, so a reload that waited checks the dates at the time it reads.
    let now = state.now();
    // The locks stay with this handler while the files are read: when it is dropped here (the
    // client went away, a takeover ran out of time), the reload ends and nothing has changed.
    let read = read_files(&state, main.as_ref(), &others, now).await;
    // From here the record and the swap are one task on the blocking pool that owns the locks.
    // Nothing is awaited between the end of the read and its start, and once started it runs
    // to its end even when this handler is dropped: a certificate is never put in force
    // without its audit record, no client that goes away can keep a recorded one from being
    // put in force, and the locks are never released half way.
    state
        .blocking(move |state| {
            let _reloading = guards;
            record_and_swap(state, main.as_deref(), &others, read, &who, now)
        })
        .await
}

/// The new certificate of the main listener, when it speaks TLS, and of each other one that does.
type NewMaterial = (Option<Material>, Vec<Material>);

/// Read and check the files of `main`, then those of each of `others`, all within
/// [`READ_LIMIT`]. A read that is late goes on by itself, counted under the name of its section
/// ([`crate::reload_reads::MAX_UNENDED`]), and what it gives is dropped.
async fn read_files(
    state: &Arc<AppState>,
    main: Option<&Arc<ServerTls>>,
    others: &[(&'static str, Arc<ServerTls>)],
    now: time::OffsetDateTime,
) -> Result<NewMaterial, LoadError> {
    let until = tokio::time::Instant::now() + READ_LIMIT;
    let read = async |tls: &Arc<ServerTls>| {
        let section = tls.name();
        let what = format!("the files of {section}");
        let (reader, tls) = (Arc::clone(state), Arc::clone(tls));
        #[cfg(test)]
        let held = crate::read_limits_tests::held(state, &what);
        let read = state.reload_reads.within(&what, READ_LIMIT, async move {
            #[cfg(test)]
            held.await;
            reader.blocking(move |_| tls.read_new(now)).await
        });
        // Each section has what the ones before it left of the limit.
        let read = tokio::time::timeout_at(until, read)
            .await
            .unwrap_or_else(|_| Err(format!("not done within {} s", READ_LIMIT.as_secs())));
        read.unwrap_or_else(|why| {
            Err(LoadError {
                problem: Problem::Unreadable,
                setting: Setting::Both,
                why: format!("reading the files: {why}"),
                section,
            })
        })
    };
    let new_main = match main {
        Some(tls) => Some(read(tls).await?),
        None => None,
    };
    let mut new_others = Vec::with_capacity(others.len());
    for (_, tls) in others {
        new_others.push(read(tls).await?);
    }
    Ok((new_main, new_others))
}

/// What a reload answers and records of one listener's new certificate.
fn summary(new: &Material, previous_certificate_sha256: &str) -> Value {
    let certificate_sha256 = new.leaf_sha256_hex();
    let (not_before, not_after) = new
        .validity
        .map(|(b, a)| (crate::tls::rfc3339(b), crate::tls::rfc3339(a)))
        .unwrap_or_default();
    json!({
        "changed": certificate_sha256 != previous_certificate_sha256,
        "certificate_sha256": certificate_sha256,
        "previous_certificate_sha256": previous_certificate_sha256,
        "not_before": not_before,
        "not_after": not_after,
        "chain_length": new.chain_len,
    })
}

/// The end of a reload, on the blocking pool, with the reload locks held: `read` is what its
/// files gave, read and checked at `now`. The audit record is appended before the swap: when it
/// cannot be appended, nothing is swapped (fail closed) and the answer is the audit error. A
/// refused read is recorded and changes nothing.
fn record_and_swap(
    state: &AppState,
    main: Option<&ServerTls>,
    others: &[(&'static str, Arc<ServerTls>)],
    read: Result<NewMaterial, LoadError>,
    who: &AdminIdentity,
    now: time::OffsetDateTime,
) -> Result<Json<Value>, ApiError> {
    let paths = |tls: &ServerTls| {
        let section = tls.section();
        json!({
            "cert_pem_path": section.cert_pem_path,
            "key_pem_path": section.key_pem_path,
        })
    };
    // The main listener's members at the top, as before another one could speak TLS; those of
    // the console and of the identity provider's listener under a member of their own.
    let mut args = main.map_or_else(|| json!({}), paths);
    for (member, tls) in others {
        args[*member] = paths(tls);
    }
    // Only a reload swaps, and reloads hold the locks: these stay the material in force until
    // the swap below.
    let previous_main = main.map(|t| t.current().leaf_sha256_hex());
    let previous_others: Vec<String> = others
        .iter()
        .map(|(_, t)| t.current().leaf_sha256_hex())
        .collect();
    let (new_main, new_others) = match read {
        Ok(new) => new,
        Err(e) => {
            state.metrics.tls_reload(false);
            let refusal = refusal(&e);
            let code = refusal.stable_code().to_string();
            tracing::warn!(code, detail = %e.reload_message(), "TLS certificate reload refused");
            if let Some(previous) = &previous_main {
                args["previous_certificate_sha256"] = json!(previous);
            }
            for ((member, _), previous) in others.iter().zip(&previous_others) {
                args[*member]["previous_certificate_sha256"] = json!(previous);
            }
            args["refused_section"] = json!(e.section);
            let _ = audit_platform(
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
    let main_summary = new_main
        .as_ref()
        .zip(previous_main.as_deref())
        .map(|(new, previous)| summary(new, previous));
    let mut body = main_summary.clone().unwrap_or_else(|| json!({}));
    for (k, v) in main_summary.iter().flat_map(|s| s.as_object()).flatten() {
        args[k] = v.clone();
    }
    let mut summaries: Vec<(&'static str, Value)> = main_summary
        .into_iter()
        .map(|s| (crate::tls::SERVER_TLS, s))
        .collect();
    for (((member, tls), new), previous) in others.iter().zip(&new_others).zip(&previous_others) {
        let summary = summary(new, previous);
        for (k, v) in summary.as_object().into_iter().flatten() {
            args[*member][k] = v.clone();
        }
        body[*member] = summary.clone();
        summaries.push((tls.name(), summary));
    }
    // No record for work whose term is not the one served (see `Leadership::may_change`);
    // checked again at the swap.
    state.leadership.may_change()?;
    // The certificates are this node's own: they are not among the digests in force, which a
    // reload of them does not change (`crate::cluster_status`, the `tls` set).
    // Audit first: no record, no swap.
    let audit_id = audit_platform(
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
            "TLS certificate reload not audited; the certificates in force are unchanged"
        );
        not_audited(TOOL, &e)
    })?;
    let not_after_unix = new_main.as_ref().map(Material::not_after_unix);
    // Only while the request's term is the one served (see `change_memory`). Every listener
    // changes in the one step.
    state.leadership.change_memory(|c| {
        let others = others.iter().map(|(_, tls)| &**tls).zip(new_others);
        for (tls, new) in main.zip(new_main).into_iter().chain(others) {
            tls.swap(new, c);
        }
    })?;
    if let Some(not_after_unix) = not_after_unix {
        state.metrics.tls_certificate_not_after(not_after_unix);
    }
    state.metrics.tls_reload(true);
    for (section, s) in &summaries {
        tracing::info!(
            section,
            changed = s["changed"].as_bool(),
            certificate_sha256 = s["certificate_sha256"].as_str(),
            previous_certificate_sha256 = s["previous_certificate_sha256"].as_str(),
            not_after = s["not_after"].as_str(),
            chain_length = s["chain_length"].as_u64(),
            "TLS certificate reloaded; new connections use it"
        );
    }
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
    use crate::tls::SERVER_TLS;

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
                section: SERVER_TLS,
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
