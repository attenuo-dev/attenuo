//! A signing key that is not the one a chain was signed with, found where keys are read with no
//! keys in force to compare them with: a start, and a tenants reload that gives keys to a tenant
//! that has none.
//!
//! **The rule.** The newest checkpoint a chain holds must verify under the keys read: the signing
//! key, the retired ones and, for an imported tenant's imported section, its source's. A chain
//! with no checkpoint passes. The rule reads one checkpoint of each chain, so its time does not
//! grow with the log. The default tenant's chain that fails stops the start, before anything is
//! signed and before a listener opens; the file is at the schema of this version by then. A
//! tenant's chain that fails leaves the tenant held with no keys
//! ([`TENANT_AUDIT_KEY_REPLACED`]); the others are served. Keys that other rows of the default
//! tenant's chain name are logged and stop nothing: for them a start reads the `kid` of every
//! checkpoint of that chain.
//!
//! On SQLite only. On Postgres a node compares the digest of its keys with the digests in force
//! before it serves ([`crate::cluster_status`]), and the store answers that there is no
//! checkpoint to compare ([`attenuo_audit::AuditChainsIn::chain_newest_checkpoint`]).
//!
//! **A key that must go.** A retired key stays among the retired keys for as long as the log
//! holds what it signed. When it cannot stay there, a keys reload drops it
//! (`allow_drop_audit_key`) while the server runs with it. Where no reload can, with the server
//! down or a tenant held (its routes answer 404, its keys reload too), the config names it:
//! `[issuer] dropped_audit_kids` for the default tenant, `[tenancy] dropped_audit_kids` for the
//! others. Either way the change is a record of the chain, and then the head is signed with the
//! key in force, so that the newest checkpoint is that key's and the next start passes. The
//! record comes first: a head that has a checkpoint is never signed again, so without a new
//! entry the old key's checkpoint would stay the newest.
//!
//! Both are lists to keep. Each check of which keys signed a chain leaves the keys they name out
//! and says so: the check above, the one of a start with an external signer
//! (`check_external`) and those of the keys reloads. `TENANTS_DROPPED` counts on SQLite only.

use std::collections::BTreeSet;

use anyhow::Context as _;
use attenuo_audit::{
    AuditChainsIn, AuditError, AuditLog, AuditSink as _, AuditStore, CheckpointKeys,
    NewestCheckpoint, TenantScoped, CONFIG_SUBJECT, KEY_DROP_TOOL as DROP_TOOL,
};
use attenuo_core::{Decision, DecisionRecord, TenantId};
use serde_json::json;
use time::OffsetDateTime;

use crate::issuer_keys::IssuerKeys;

/// The code of a tenant held with no keys because its chain's newest checkpoint does not verify
/// under the keys read for it.
pub const TENANT_AUDIT_KEY_REPLACED: &str = "tenant_audit_key_replaced";

/// The setting that names the keys left out for the default tenant's chain.
pub(crate) const DROPPED: &str = "[issuer] dropped_audit_kids";

/// The setting that names them for the chains of the other tenants.
pub(crate) const TENANTS_DROPPED: &str = "[tenancy] dropped_audit_kids";

/// Tenants named in one log line.
const NAMED: usize = 20;

/// The issuer's keys as a start read them, and the keys of [`DROPPED`].
pub(crate) struct AtStart<'a> {
    /// The keys read.
    pub(crate) keys: &'a IssuerKeys,
    /// [`DROPPED`].
    pub(crate) dropped: &'a [String],
}

/// A chain whose newest checkpoint is of a key that the config lists as dropped, with the change
/// recorded in it: its head is left to sign with the key in force.
#[derive(Debug)]
#[must_use = "the head must be signed"]
pub(crate) struct Accepted {
    tenant: TenantId,
}

/// `` `a`, `b` ``.
pub(crate) fn backquoted<'a>(kids: impl IntoIterator<Item = &'a String>) -> String {
    let kids: BTreeSet<&String> = kids.into_iter().collect();
    kids.into_iter()
        .map(|k| format!("`{k}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `kids` without those of `dropped`, and those left out.
pub(crate) fn without_dropped(
    kids: impl IntoIterator<Item = String>,
    dropped: &[String],
) -> (Vec<String>, Vec<String>) {
    kids.into_iter().partition(|k| !dropped.contains(k))
}

/// Refuse a [`DROPPED`] that names a key among `keys`: it cannot be trusted and dropped.
///
/// # Errors
///
/// The refusal, which names the keys.
pub(crate) fn check_dropped(keys: &IssuerKeys, dropped: &[String]) -> anyhow::Result<()> {
    let known = keys.audit_kids();
    let both: Vec<&String> = dropped.iter().filter(|k| known.contains(k)).collect();
    if !both.is_empty() {
        anyhow::bail!(
            "{DROPPED} lists kid {}, which is among the keys read (the signing key and the \
             retired ones): take it out of the one or the other",
            backquoted(both)
        );
    }
    Ok(())
}

impl AtStart<'_> {
    /// The checks of a start on the log it opened, before anything is signed: with an external
    /// signer [`check_external`], then the rule of this module on the default tenant's chain.
    /// `Some` when the chain passes only for [`DROPPED`].
    ///
    /// No other chain can be signed by the issuer's key here: each tenant's chain and the
    /// platform's have keys of their own or none
    /// ([`attenuo_audit::AuditChainsIn::chains_require_own_keys`], which comes first).
    ///
    /// # Errors
    ///
    /// The refusals, and a store fault.
    pub(crate) fn check(&self, audit: &dyn AuditStore) -> anyhow::Result<Option<Listed>> {
        check_external(self.keys, self.dropped, audit)?;
        let keys = self.keys;
        let newest = audit
            .chain_newest_checkpoint(&TenantId::default_tenant(), &keys.checkpoint_keys)
            .context("reading the newest checkpoint of the audit log")?;
        let Some(newest) = newest else {
            return Ok(None);
        };
        let signing = keys.issuer.key_id();
        let known = keys.audit_kids().contains(&newest.kid);
        let Some(why) = &newest.refused else {
            if newest.kid != signing {
                tracing::info!(
                    signing_kid = %signing,
                    newest_checkpoint_kid = %newest.kid,
                    newest_checkpoint_seq = newest.seq,
                    "the audit log's newest checkpoint is of a retired key: the signing key \
                     changed since"
                );
            }
            self.name_others(audit);
            return Ok(None);
        };
        if known {
            anyhow::bail!(
                "the audit log's newest checkpoint, at seq {}, names kid `{}`, which is among \
                 the keys read, and does not verify under it: {why}. The log's file was changed \
                 or damaged. Keep a copy of it, run `attenuo audit verify` on it, and restore \
                 the log from a backup",
                newest.seq,
                newest.kid
            );
        }
        if self.dropped.contains(&newest.kid) {
            self.name_others(audit);
            return Ok(Some(Listed {
                tenant: TenantId::default_tenant(),
                newest,
                signing,
            }));
        }
        if keys.paths().signing.is_none() && keys.issuer.signer_backend().is_none() {
            tracing::warn!(
                signing_kid = %signing,
                newest_checkpoint_kid = %newest.kid,
                "[issuer] private_key_pem_path is not set, so each start signs the audit log \
                 with a new key: the checkpoints of the earlier starts do not verify under the \
                 keys of this one"
            );
            return Ok(None);
        }
        anyhow::bail!(
            "the audit log's newest checkpoint, at seq {}, names kid `{}`, which is not among \
             the keys read (the signing key is kid `{signing}`). If the signing key changed, \
             list the old key's file in [issuer] previous_audit_key_paths (or \
             previous_key_paths, while tokens it signed are alive). If the key file was missing, \
             this start may have written a new key in its place: put the old file back. If this \
             log is not the one of these keys, give the server the right one. If the old key \
             must not be trusted any more, list its kid in {DROPPED}",
            newest.seq,
            newest.kid
        );
    }

    /// Log the keys that signed other checkpoints and anchors the log holds and are not among
    /// the keys read, and those that [`DROPPED`] leaves out. They stop nothing.
    fn name_others(&self, audit: &dyn AuditStore) {
        if self.keys.issuer.signer_backend().is_some() {
            return; // [`check_external`] has refused the ones and named the others.
        }
        let kids = match audit.signing_kids() {
            Ok(kids) => kids,
            Err(e) => {
                tracing::warn!(error = %e, "the keys that signed the audit log were not read");
                return;
            }
        };
        let known = self.keys.audit_kids();
        let unknown = kids.into_iter().filter(|k| !known.contains(k));
        let (others, left_out) = without_dropped(unknown, self.dropped);
        note_left_out(&left_out);
        if others.is_empty() {
            return;
        }
        // `audit verify` starts at the newest anchor: under an unknown key it cannot check where
        // the log starts.
        let start = audit.newest_anchor().ok().flatten();
        let start = start
            .map(|a| a.anchor.kid)
            .filter(|kid| others.contains(kid));
        tracing::warn!(
            kids = ?others,
            anchor_kid = ?start,
            "the audit log holds checkpoints or anchors of keys that are not among the keys \
             read: `audit verify` reports them as signed by an unknown key. With an anchor_kid, \
             the anchor the log starts from is one of them, and the start of the log is not \
             checked either. List the keys' files in [issuer] previous_audit_key_paths"
        );
    }
}

/// Log the keys that [`DROPPED`] left out of a check.
fn note_left_out(kids: &[String]) {
    if !kids.is_empty() {
        tracing::info!(
            kids = ?kids,
            "the audit log holds checkpoints or anchors of keys that [issuer] \
             dropped_audit_kids lists: the check of the keys leaves them out"
        );
    }
}

/// A chain that passes only because the config lists the key of its newest checkpoint: the change
/// is still to be recorded.
#[derive(Debug)]
#[must_use = "the change must be recorded before the new key signs"]
pub(crate) struct Listed {
    tenant: TenantId,
    newest: NewestCheckpoint,
    signing: String,
}

impl Listed {
    /// The setting that lists the key.
    fn setting(&self) -> &'static str {
        if self.tenant.is_default() {
            DROPPED
        } else {
            TENANTS_DROPPED
        }
    }

    /// Write the change in the chain. Before the store's signer starts, or before a tenant's
    /// chain gets its key: the record is there before the new key signs anything, however many
    /// entries of the chain are unsigned ([`attenuo_audit::held_to_no_bound`]), and its append
    /// starts no signer.
    ///
    /// # Errors
    ///
    /// The chain did not take the record. The new key must not sign it then.
    pub(crate) fn record<A: AuditStoreChains + ?Sized>(
        self,
        audit: &A,
    ) -> Result<Accepted, AuditError> {
        append_to(
            audit,
            &self.tenant,
            drop_record(
                CONFIG_SUBJECT,
                &self.newest,
                &self.signing,
                Some(self.setting()),
            ),
        )?;
        tracing::warn!(
            tenant = %self.tenant,
            dropped_kid = %self.newest.kid,
            signing_kid = %self.signing,
            newest_checkpoint_seq = self.newest.seq,
            "the newest checkpoint of an audit chain is of a key that dropped_audit_kids lists: \
             the chain goes on under the new key, with a record of it. Keep the entry for as \
             long as the chain holds what the key signed"
        );
        Ok(Accepted {
            tenant: self.tenant,
        })
    }
}

impl Accepted {
    /// Have the head signed with the key in force, once the signer runs. A head that cannot be
    /// signed now is a warning: a start before the next checkpoint finds the old key's again, and
    /// does all of this again.
    pub(crate) fn settle<A: AuditStoreChains + ?Sized>(self, audit: &A) {
        not_signed(&self.tenant, sign_head(audit, &self.tenant));
    }
}

fn not_signed(tenant: &TenantId, signed: Result<(), AuditError>) {
    if let Err(e) = signed {
        tracing::warn!(
            tenant = %tenant,
            error = %e,
            "the head of an audit chain is not signed with its new key yet"
        );
    }
}

/// [`Accepted::settle`] for tenants' chains, whose keys are on them: all the heads are asked for
/// together, and waited for at most [`attenuo_audit::SIGNING_BUDGET`].
pub(crate) fn settle_tenants<A: AuditStoreChains + ?Sized>(audit: &A, accepted: Vec<Accepted>) {
    if accepted.is_empty() {
        return;
    }
    let tenants: Vec<TenantId> = accepted.into_iter().map(|a| a.tenant).collect();
    match audit.chains_checkpoint_heads(&tenants, OffsetDateTime::now_utc()) {
        Ok(signed) => {
            for (tenant, signed) in tenants.iter().zip(signed) {
                not_signed(tenant, signed);
            }
        }
        Err(e) => tracing::warn!(
            tenants = tenants.len(),
            error = %e,
            "the heads of audit chains with a new key could not be read, and are not signed yet"
        ),
    }
}

/// The log and the chains of one store.
pub(crate) trait AuditStoreChains: AuditLog + AuditChainsIn {}

impl<T: AuditLog + AuditChainsIn + ?Sized> AuditStoreChains for T {}

fn append_to<A: AuditStoreChains + ?Sized>(
    audit: &A,
    tenant: &TenantId,
    record: DecisionRecord,
) -> Result<(), AuditError> {
    if tenant.is_default() {
        audit.append(record).map(drop)
    } else {
        audit
            .chain_append(tenant, record, attenuo_audit::ChainOptions::default())
            .map(drop)
    }
}

fn sign_head<A: AuditStoreChains + ?Sized>(audit: &A, tenant: &TenantId) -> Result<(), AuditError> {
    let now = OffsetDateTime::now_utc();
    if tenant.is_default() {
        audit.checkpoint_signed(now).map(drop)
    } else {
        audit.chain_checkpoint_signed(tenant, now).map(drop)
    }
}

/// The record of [`DROP_TOOL`]: the key of `newest` is trusted no more, for `setting` when one of
/// the config lists it, and `signing` signs.
fn drop_record(
    subject: &str,
    newest: &NewestCheckpoint,
    signing: &str,
    setting: Option<&str>,
) -> DecisionRecord {
    let mut arguments = json!({
        "dropped_kid": newest.kid,
        "newest_checkpoint_seq": newest.seq,
        "signing_kid": signing,
    });
    if let Some(setting) = setting {
        arguments["setting"] = json!(setting);
    }
    crate::routes::admin_record_by(
        subject.to_owned(),
        DROP_TOOL,
        Decision::Allow,
        crate::routes::REASON_ADMIN_ACTION,
        Vec::new(),
        arguments,
        OffsetDateTime::now_utc(),
    )
}

/// After a keys reload put `keys` in force on the chain of `audit`, whose signing key is
/// `signing`: leave its newest checkpoint one that verifies under them, so that the next start
/// takes the keys. Nothing to do when it does, or when the chain has none. Else the head is
/// signed; when it has a checkpoint already (the reload's own record may have been signed with
/// the key that went), a record by `subject` is written first.
///
/// # Errors
///
/// Why the newest checkpoint is still one that does not verify, for a warning
/// ([`not_settled`]): the reload stands. One that names a key of `keys` is damage and no change
/// of keys: nothing is signed or recorded for it.
pub(crate) fn settle_reload(
    audit: &TenantScoped<dyn AuditStore>,
    keys: &CheckpointKeys,
    signing: &str,
    subject: &str,
) -> Result<(), NotSettled> {
    let left = || -> Result<Option<NewestCheckpoint>, AuditError> {
        let newest = audit.newest_checkpoint(keys)?;
        Ok(newest.filter(|n| n.refused.is_some()))
    };
    let settle = || -> Result<Option<NewestCheckpoint>, AuditError> {
        match left()? {
            None => return Ok(None),
            Some(damaged) if keys.contains(&damaged.kid) => return Ok(Some(damaged)),
            Some(_) => {}
        }
        audit.checkpoint_signed(OffsetDateTime::now_utc())?;
        let Some(newest) = left()? else {
            return Ok(None);
        };
        audit.append(drop_record(subject, &newest, signing, None))?;
        audit.checkpoint_signed(OffsetDateTime::now_utc())?;
        left()
    };
    match settle() {
        Ok(None) => Ok(()),
        Ok(Some(n)) if keys.contains(&n.kid) => Err(NotSettled::Damaged(n)),
        Ok(Some(n)) => Err(NotSettled::Unsigned(format!(
            "its newest checkpoint is still kid `{}`'s",
            n.kid
        ))),
        Err(e) => Err(NotSettled::Unsigned(e.to_string())),
    }
}

/// With an external signer (ADR-0035), refuse to start when a key that signed an audit
/// checkpoint or prune anchor the log holds is not among the verifying keys: `audit verify`
/// would then report them as signed by an unknown key. The keys come from Vault and
/// `expected_kids`, so a version trimmed in Vault, or left out of `expected_kids`, would drop
/// one without anyone asking; a keys reload refuses the same (`keys_reload_drops_audit_key`).
/// With Google Cloud KMS they come from the versions the config names, so there it is a version
/// left out of `verify_versions`.
/// An HSM (`[issuer.pkcs11]`) has one key for the issuer, so there the earlier ones can only
/// come from `previous_audit_key_paths`, or from `previous_key_paths` when the tokens they
/// signed must go on verifying.
/// The keys of [`DROPPED`] are left out. A key file is not held to this: only the newest
/// checkpoint counts there ([`AtStart::check`]).
///
/// # Errors
///
/// The refusal, and a store fault.
pub(crate) fn check_external(
    keys: &IssuerKeys,
    dropped: &[String],
    audit: &dyn AuditStore,
) -> anyhow::Result<()> {
    let Some(backend) = keys.issuer.signer_backend() else {
        return Ok(());
    };
    let trusted = keys.audit_kids();
    let unknown = audit
        .signing_kids()?
        .into_iter()
        .filter(|k| !trusted.contains(k));
    let (missing, left_out) = without_dropped(unknown, dropped);
    if missing.is_empty() {
        note_left_out(&left_out);
        return Ok(());
    }
    let missing = backquoted(&missing);
    if backend == crate::external_signer::gcp_kms::BACKEND {
        anyhow::bail!(
            "[issuer.gcp_kms]: the audit log holds checkpoints or anchors signed by kid \
             {missing}, which is not among the verifying keys (key_version, verify_versions, \
             previous_key_paths and previous_audit_key_paths), so `audit verify` would fail. \
             Name the version in verify_versions and its kid in expected_kids, or put the key's \
             public file in previous_audit_key_paths (previous_key_paths only if the tokens it \
             signed must go on verifying)"
        );
    }
    if backend == crate::external_signer::pkcs11::BACKEND {
        anyhow::bail!(
            "[issuer.pkcs11]: the audit log holds checkpoints or anchors signed by kid \
             {missing}, which is not among the verifying keys (the HSM's key, \
             previous_key_paths and previous_audit_key_paths), so `audit verify` would fail. Put \
             the key's public file in previous_audit_key_paths (previous_key_paths only if the \
             tokens it signed must go on verifying)"
        );
    }
    anyhow::bail!(
        "[issuer.vault]: the audit log holds checkpoints or anchors signed by kid {missing}, \
         which is not among the verifying keys (Vault's versions that expected_kids lists, \
         previous_key_paths and previous_audit_key_paths), so `audit verify` would fail. Add the \
         kid to expected_kids if Vault still lists its version, or put the key's public file in \
         previous_audit_key_paths (previous_key_paths only if the tokens it signed must go on \
         verifying)"
    );
}

/// Why [`settle_reload`] did not leave a chain that the next start takes.
#[derive(Debug)]
pub(crate) enum NotSettled {
    /// The head is not signed with the new key, and why.
    Unsigned(String),
    /// The newest checkpoint names a key in force and does not verify under it.
    Damaged(NewestCheckpoint),
}

/// The warning of a keys reload whose chain [`settle_reload`] did not settle: `then` is what the
/// next start does.
pub(crate) fn not_settled(then: &str, why: &NotSettled) -> String {
    match why {
        NotSettled::Unsigned(why) => format!(
            "the head of the audit chain is not signed with the new key ({why}): while its \
             newest checkpoint is of a key that is not among the keys, {then}. The next \
             checkpoint puts this right"
        ),
        NotSettled::Damaged(n) => format!(
            "the newest checkpoint of the audit chain, at seq {}, names kid `{}`, which is in \
             force, and does not verify under it: the store was changed or damaged, and {then} \
             while it is the newest one. Keep a copy of the store and run `attenuo audit verify`",
            n.seq, n.kid
        ),
    }
}

/// The tenants of one pass whose chain's newest checkpoint is of a retired key of theirs, for
/// one log line.
#[derive(Default)]
pub(crate) struct Rotated {
    named: Vec<String>,
    count: usize,
}

impl Rotated {
    fn note(&mut self, tenant: &TenantId, before: &str, signing: &str) {
        self.count += 1;
        if self.named.len() < NAMED {
            self.named.push(format!("{tenant}: {before} to {signing}"));
        }
    }

    /// The line, when there is anything to say.
    pub(crate) fn log(&self) {
        if self.count > 0 {
            tracing::info!(
                tenants = self.count,
                first = ?self.named,
                "tenants whose audit chain's newest checkpoint is of a retired key of theirs: \
                 their signing key changed since"
            );
        }
    }
}

/// What the rule of this module says of a tenant's chain and the keys read for it.
#[derive(Debug)]
pub(crate) enum OfTenant {
    /// Its chain may have the keys.
    Passes,
    /// It may, for [`TENANTS_DROPPED`] only, and the chain has the record of it.
    Accepted(Accepted),
    /// It is not given them, and why.
    Replaced(String),
}

/// Why a tenant whose keys read are `keys` is not given them for `dropped`,
/// [`TENANTS_DROPPED`]: one of the keys is listed there.
pub(crate) fn holds_dropped(keys: &IssuerKeys, dropped: &[String]) -> Option<String> {
    let known = keys.audit_kids();
    let both: Vec<&String> = dropped.iter().filter(|k| known.contains(k)).collect();
    (!both.is_empty()).then(|| {
        format!(
            "its keys hold kid {}, which {TENANTS_DROPPED} lists: take the key's file away, or \
             the entry",
            backquoted(both)
        )
    })
}

/// The rule of this module for the chain of `tenant`: `issuer` are the keys read, `keys` what the
/// chain would trust with them, `dropped` is [`TENANTS_DROPPED`]. A chain accepted for `dropped`
/// has the record of it when this returns.
///
/// # Errors
///
/// A store fault, the record not taken among them: the chain must not get the keys.
pub(crate) fn of_tenant<A: AuditStoreChains + ?Sized>(
    audit: &A,
    tenant: &TenantId,
    keys: &CheckpointKeys,
    issuer: &IssuerKeys,
    dropped: &[String],
    rotated: &mut Rotated,
) -> Result<OfTenant, AuditError> {
    let signing = issuer.issuer.key_id();
    // Whatever the chain holds, a chain with no checkpoint too.
    if let Some(why) = holds_dropped(issuer, dropped) {
        tracing::error!(
            tenant = %tenant,
            code = TENANT_AUDIT_KEY_REPLACED,
            signing_kid = %signing,
            reason = %why,
            "a tenant is held with no keys: one of them is listed as dropped"
        );
        return Ok(OfTenant::Replaced(why));
    }
    let Some(newest) = audit.chain_newest_checkpoint(tenant, keys)? else {
        return Ok(OfTenant::Passes);
    };
    let Some(why) = &newest.refused else {
        // The checkpoint of an import is its source's: no key of the tenant changed.
        if newest.kid != signing && issuer.audit_kids().contains(&newest.kid) {
            rotated.note(tenant, &newest.kid, &signing);
        }
        return Ok(OfTenant::Passes);
    };
    // One of the keys given, an import's source key too: damage, which no list lets pass.
    let damaged = keys.contains(&newest.kid);
    if !damaged && dropped.contains(&newest.kid) {
        let listed = Listed {
            tenant: tenant.clone(),
            newest,
            signing,
        };
        return listed.record(audit).map(OfTenant::Accepted);
    }
    let why = if damaged {
        format!(
            "the newest checkpoint of its audit chain, at seq {}, names kid `{}`, which is among \
             the keys read, and does not verify under it: {why}. The store was changed or \
             damaged: keep a copy of it, run `attenuo audit verify` on the tenant's chain, and \
             restore it from a backup",
            newest.seq, newest.kid
        )
    } else {
        format!(
            "the newest checkpoint of its audit chain, at seq {}, names kid `{}` and does not \
             verify under the keys read, whose signing key is kid `{signing}` ({why}). Put that \
             key back among the tenant's retired keys and reload the tenants. If it must not be \
             trusted any more, list its kid in {TENANTS_DROPPED} and restart the server",
            newest.seq, newest.kid
        )
    };
    tracing::error!(
        tenant = %tenant,
        code = TENANT_AUDIT_KEY_REPLACED,
        signing_kid = %signing,
        newest_checkpoint_kid = %newest.kid,
        newest_checkpoint_seq = newest.seq,
        reason = %why,
        "a tenant is held with no keys: its audit chain is not one of the keys read for it"
    );
    Ok(OfTenant::Replaced(why))
}

#[cfg(test)]
#[path = "key_change_tests.rs"]
mod tests;
