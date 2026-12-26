//! The last checkpoint of the audit chain of a tenant that a tenants reload takes out: its
//! directory is gone, or says `enabled = false`.
//!
//! Nothing signs a tenant's chain once its keys are out of force. The timer signs the heads only
//! every `[audit] checkpoint_interval_seconds`, so without this step the records since its last run
//! would stay unsigned, and the whole chain of a tenant taken out before its first one. So the
//! reload asks the signer for a checkpoint of each such chain's head after the tenants' routes are
//! gone and before the chains lose their keys ([`crate::tenancy::put_keyring_in_force`]).
//!
//! **Best effort, within one budget.** All the chains together get
//! [`SIGNING_BUDGET`](attenuo_audit::SIGNING_BUDGET), however many they are, and the reload goes on
//! whatever they answer: a key service that is down does not keep a tenant in service. One that
//! does not answer for one tenant can use up the time of the others too. What was not signed is
//! said in the reload's `warnings`, and a retire of such a tenant shows it
//! ([`crate::tenancy::names::retire`]).
//!
//! **Only under keys in force.** The chain's own signer signs, which the store holds only while the
//! tenant's keys are in force. On Postgres they go in force only once the chain was judged under them;
//! SQLite judges no tenant's chain. A tenant that was held, or whose chain was not judged, has none:
//! it is named, never signed.
//!
//! **An empty chain too.** It is signed at seq 0, its genesis hash, so that the name of a tenant that
//! was never used can be served again after a retire, like any other.
//!
//! A takeover takes no part, neither its tenants reload nor its reads of the keys: the keys it finds
//! in memory were not judged in its term, so nothing is asked to be signed with them.

use attenuo_audit::AuditError;
use attenuo_core::TenantId;
use time::OffsetDateTime;

use crate::cluster_status::shown;
use crate::state::AppState;
use crate::tenancy::keys::Keyring;

/// The tenants of `before` that `next` serves no more.
pub(crate) fn taken_out(before: &Keyring, next: &Keyring) -> Vec<TenantId> {
    let gone = before.keys().filter(|name| !next.contains_key(*name));
    let gone = gone.filter_map(|name| TenantId::parse(name).ok());
    gone.filter(|t| !t.is_default()).collect()
}

/// Ask for a checkpoint, at `now`, of the head of the chain of each of `gone`, tenants whose routes
/// are gone and whose chains still have their keys: the reload's warnings for those that have none.
/// They name the first tenants and count the others. The caller holds the keyring lock.
pub(crate) fn sign(s: &AppState, gone: &[TenantId], now: OffsetDateTime) -> Vec<String> {
    if gone.is_empty() {
        return Vec::new();
    }
    #[cfg(test)]
    if let Some(t) = s.tenancy() {
        let hook = t.before_last_checkpoints.lock();
        let hook = hook
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        gone.iter()
            .for_each(|g| hook.iter().for_each(|h| h(g.as_str())));
    }
    let answers = match s.unscoped_audit().chains_checkpoint_heads(gone, now) {
        Ok(answers) => answers,
        Err(e) => {
            tracing::error!(
                error = %e,
                tenants = gone.len(),
                "the audit chains of the tenants taken out could not be read for their last \
                 checkpoint"
            );
            return vec![not_signed(&names(gone))];
        }
    };
    let (mut keyless, mut failed, mut first) = (Vec::new(), Vec::new(), None);
    for (tenant, answer) in gone.iter().zip(answers) {
        match answer {
            Ok(()) => {}
            Err(AuditError::NoCheckpointSigner) => keyless.push(tenant.to_string()),
            Err(e) => {
                failed.push(tenant.to_string());
                first.get_or_insert(e);
            }
        }
    }
    let mut warnings = Vec::new();
    if let Some(e) = first {
        tracing::warn!(
            tenants = %shown(&failed),
            error = %e,
            "the audit chains of tenants taken out got no last checkpoint; the error is the \
             first one's"
        );
        warnings.push(not_signed(&failed));
    }
    if !keyless.is_empty() {
        tracing::warn!(
            tenants = %shown(&keyless),
            "tenants taken out had no keys in force: their audit chains got no last checkpoint"
        );
        warnings.push(format!(
            "taken out with no keys in force, so the last records of the audit chain may be \
             unsigned: {}",
            shown(&keyless)
        ));
    }
    warnings
}

fn names(tenants: &[TenantId]) -> Vec<String> {
    tenants.iter().map(TenantId::to_string).collect()
}

fn not_signed(tenants: &[String]) -> String {
    format!(
        "taken out with no checkpoint of the last records of the audit chain, which nothing signs \
         while the tenant has no keys: {}",
        shown(tenants)
    )
}
