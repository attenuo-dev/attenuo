//! The rows of delegated token keys (ADR-0041 section 2): the table `delegated_keys`, one row
//! per key of a tenant, holding the certificate the authority signed for it
//! ([`KeyCertificate`]). A row holds no private key.
//!
//! **A row is not to be trusted on its own.** The store has no key of the authority, so it does
//! not check the signature of a certificate. It checks that the certificate reads strictly and
//! says the same as the columns beside it ([`DelegatedKeyRow::check`]), which finds a mistake
//! and not an attack. A key is trusted only after [`KeyCertificate::verify`] or
//! [`Issuer::trust_delegated_key`](attenuo_token::Issuer::trust_delegated_key), which also
//! compare the issuer.
//!
//! **A withdrawal is not signed.** `withdrawn_at` is a mark of the store alone. The triggers and
//! the grants of the runtime role keep it, but whoever can write the store past them can take
//! it back, and the key verifies again until its `verify_until`, which the authority did sign.
//!
//! **Rows are kept.** The audit record of a key names only a digest of its certificate, so the
//! certificate must stay readable. The runtime role cannot delete a row, and nothing prunes the
//! table. A tenant whose key is replaced every hour adds under 9,000 rows a year of less than
//! 1 KB each. Which of them may go together with a prune of the audit log is decided in
//! ADR-0041 (the amendment on the server, item 20), and needs a migration: the guard refuses
//! every delete.
//!
//! [`DelegatedKeysIn`] is what a store implements. Every method names its tenant and reads or
//! changes only that tenant's rows. The memory, SQLite and Postgres lease stores implement it;
//! the conformance suite runs the same cases on each
//! (`tests/conformance/cases/delegated_keys.rs`). [`DelegatedKeys`] is the same for one tenant,
//! on a [`TenantScoped`](crate::TenantScoped) handle, which is what a server uses.

use std::collections::BTreeMap;
use std::sync::Mutex;

use attenuo_core::TenantId;
use attenuo_token::delegation::KeyCertificate;
use time::OffsetDateTime;

use crate::error::AuditError;
use crate::key_rows::valid_key_id;

/// The schema version that adds the table, in SQLite and in Postgres.
pub(crate) const DELEGATED_KEYS_SCHEMA: u32 = 23;

/// The longest node a row holds: a node id is a name of at most 64 characters, `/` and 32 hex
/// digits.
const MAX_NODE: usize = 97;
/// The largest certificate, in bytes of its JSON text.
const MAX_CERTIFICATE: usize = 4096;
/// How long before the time of a withdrawal a key may have ended and still be marked, in
/// seconds. The clock of another node, or of this one later, may be behind the one that
/// withdraws, and the key would be in force again there.
const WITHDRAW_MARGIN: i64 = 3600;
/// The last second of the year 9999, the last one a stored time can name.
const MAX_TIME: i64 = 253_402_300_799;

/// One row of `delegated_keys`, without its tenant (every method of [`DelegatedKeysIn`] names
/// it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedKeyRow {
    /// The key's `kid`: 1 to 64 of `A-Z a-z 0-9 - _`.
    pub kid: String,
    /// The node that made the key, as its certificate names it: 1 to 97 printable ASCII
    /// characters without a space, so a node's name or its id.
    pub node: String,
    /// The leader epoch of that node when it made the key; `None` on a store without one.
    pub epoch: Option<u64>,
    /// The `kid` of the authority that signed the certificate: of the form of `kid`.
    pub certified_by: String,
    /// The key signs from this time on, Unix seconds.
    pub not_before: i64,
    /// The key signs no more from this time on, Unix seconds.
    pub not_after: i64,
    /// What the key signed verifies no more from this time on, Unix seconds.
    pub verify_until: i64,
    /// The JSON text of the [`KeyCertificate`], at most 4096 bytes.
    pub certificate: String,
    /// When the row was made.
    pub created_at: OffsetDateTime,
    /// When the key was withdrawn, if it was. Once set it never changes.
    pub withdrawn_at: Option<OffsetDateTime>,
}

fn invalid(what: &str) -> AuditError {
    AuditError::Storage(format!(
        "a delegated key row's {what} is not of the stored form"
    ))
}

fn differs(what: &str) -> AuditError {
    AuditError::Storage(format!(
        "a delegated key row's certificate names another {what} than the row"
    ))
}

/// `at` in UTC, when the stores can hold it: a time of the years 1 to 9999.
pub(crate) fn in_stored_years(at: OffsetDateTime) -> Option<OffsetDateTime> {
    at.checked_to_offset(time::UtcOffset::UTC)
        .filter(|t| (1..=9999).contains(&t.year()))
}

/// [`in_stored_years`], or the error that names the column `what`.
pub(crate) fn stored_time(at: OffsetDateTime, what: &str) -> Result<OffsetDateTime, AuditError> {
    in_stored_years(at).ok_or_else(|| invalid(what))
}

fn valid_node(node: &str) -> bool {
    (1..=MAX_NODE).contains(&node.len()) && node.bytes().all(|b| (b'!'..=b'~').contains(&b))
}

/// Refuse a tenant whose tokens no key signs: the platform has an audit chain and no tokens.
fn check_tenant(tenant: &TenantId) -> Result<(), AuditError> {
    if tenant.is_platform() {
        return Err(AuditError::Storage(
            "the platform signs no tokens and has no delegated keys".into(),
        ));
    }
    Ok(())
}

impl DelegatedKeyRow {
    /// The row of the key `certificate` certifies, made at `created_at` by a node of `epoch`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when the row is not of the stored form
    /// ([`DelegatedKeyRow::check`]).
    pub fn new(
        tenant: &TenantId,
        certificate: &KeyCertificate,
        epoch: Option<u64>,
        created_at: OffsetDateTime,
    ) -> Result<Self, AuditError> {
        let row = Self {
            kid: certificate.kid.clone(),
            node: certificate.node.clone(),
            epoch,
            certified_by: certificate.certified_by.clone(),
            not_before: certificate.not_before,
            not_after: certificate.not_after,
            verify_until: certificate.verify_until,
            certificate: serde_json::to_string(certificate)?,
            created_at: stored_time(created_at, "created_at")?,
            withdrawn_at: None,
        };
        row.check(tenant)?;
        Ok(row)
    }

    /// The certificate, read strictly: a member it does not know, or one given twice, is
    /// refused, and so is an array of the members. Its signature is not checked (module docs).
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for a text that is not a certificate.
    pub fn read_certificate(&self) -> Result<KeyCertificate, AuditError> {
        // The derived reader takes an array of the members too, which the schemas refuse.
        if !self
            .certificate
            .trim_start_matches([' ', '\t', '\n', '\r'])
            .starts_with('{')
        {
            return Err(invalid("certificate"));
        }
        serde_json::from_str(&self.certificate).map_err(|_| invalid("certificate"))
    }

    /// Whether the row is one the store of `tenant` may hold: every column of the form the
    /// schema checks, the times in order, and a certificate that reads strictly and names
    /// the same tenant, key, node, authority and times. Every store checks a row with this
    /// before it writes it and after it read it. The signature is not checked (module docs).
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] naming the first thing that is wrong.
    pub fn check(&self, tenant: &TenantId) -> Result<(), AuditError> {
        check_tenant(tenant)?;
        if !valid_key_id(&self.kid) {
            return Err(invalid("kid"));
        }
        if !valid_node(&self.node) {
            return Err(invalid("node"));
        }
        if self.epoch.is_some_and(|e| i64::try_from(e).is_err()) {
            return Err(invalid("epoch"));
        }
        if !valid_key_id(&self.certified_by) {
            return Err(invalid("certified_by"));
        }
        if self.not_before < 0 {
            return Err(invalid("not_before"));
        }
        if self.not_after <= self.not_before {
            return Err(invalid("not_after (after not_before)"));
        }
        if self.verify_until < self.not_after || self.verify_until > MAX_TIME {
            return Err(invalid("verify_until (not before not_after)"));
        }
        if self.certificate.len() > MAX_CERTIFICATE {
            return Err(invalid("certificate (at most 4096 bytes)"));
        }
        stored_time(self.created_at, "created_at")?;
        if let Some(at) = self.withdrawn_at {
            stored_time(at, "withdrawn_at")?;
        }
        let certificate = self.read_certificate()?;
        if certificate.tenant != tenant.as_str() {
            return Err(differs("tenant"));
        }
        if certificate.kid != self.kid {
            return Err(differs("kid"));
        }
        if certificate.node != self.node {
            return Err(differs("node"));
        }
        if certificate.certified_by != self.certified_by {
            return Err(differs("certified_by"));
        }
        if certificate.not_before != self.not_before {
            return Err(differs("not_before"));
        }
        if certificate.not_after != self.not_after {
            return Err(differs("not_after"));
        }
        if certificate.verify_until != self.verify_until {
            return Err(differs("verify_until"));
        }
        Ok(())
    }

    /// [`DelegatedKeyRow::check`], and that the row is not withdrawn: only a row that is there
    /// is withdrawn.
    pub(crate) fn check_new(&self, tenant: &TenantId) -> Result<(), AuditError> {
        self.check(tenant)?;
        if self.withdrawn_at.is_some() {
            return Err(invalid("withdrawn_at (unset in a new row)"));
        }
        Ok(())
    }
}

/// [`DelegatedKeysIn`] for one tenant: what a [`TenantScoped`](crate::TenantScoped) handle on
/// a store offers, so that its holder cannot name another tenant.
///
/// # Errors
///
/// As the method of the same name of [`DelegatedKeysIn`].
pub trait DelegatedKeys: Send + Sync {
    /// [`DelegatedKeysIn::insert_delegated_key`] for the handle's tenant.
    ///
    /// # Errors
    ///
    /// As there.
    fn insert_delegated_key(&self, row: &DelegatedKeyRow) -> Result<bool, AuditError>;

    /// [`DelegatedKeysIn::delegated_key`] for the handle's tenant.
    ///
    /// # Errors
    ///
    /// As there.
    fn delegated_key(&self, kid: &str) -> Result<Option<DelegatedKeyRow>, AuditError>;

    /// [`DelegatedKeysIn::delegated_keys_in_force`] for the handle's tenant.
    ///
    /// # Errors
    ///
    /// As there.
    fn delegated_keys_in_force(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<DelegatedKeyRow>, AuditError>;

    /// [`DelegatedKeysIn::withdraw_delegated_keys`] for the handle's tenant.
    ///
    /// # Errors
    ///
    /// As there.
    fn withdraw_delegated_keys(&self, at: OffsetDateTime) -> Result<Vec<String>, AuditError>;
}

/// The delegated token keys of the tenants (module docs). A method reads or changes only the
/// rows of the tenant it names: a row of one tenant is unknown to every other.
///
/// No method deletes a row, and the one change of a row is its withdrawal.
///
/// # Errors
///
/// Every method can fail on a store fault, as listed on [`LeaseStore`](crate::LeaseStore). A
/// row read back that [`DelegatedKeyRow::check`] refuses is [`AuditError::Storage`].
pub trait DelegatedKeysIn: Send + Sync {
    /// Insert `row` for `tenant`. Returns `false`, with nothing changed, when the tenant holds
    /// a row of that `kid`, whatever its state. When this returns `Ok(true)` the row is
    /// durable, so a key that signs only after the call is never found without its row.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for a row that is not of the stored form or already withdrawn,
    /// with nothing written; a store fault.
    fn insert_delegated_key(
        &self,
        tenant: &TenantId,
        row: &DelegatedKeyRow,
    ) -> Result<bool, AuditError>;

    /// The row `kid` of `tenant` whatever its state, or `None`.
    ///
    /// # Errors
    ///
    /// A store fault, or a row not of the stored form.
    fn delegated_key(
        &self,
        tenant: &TenantId,
        kid: &str,
    ) -> Result<Option<DelegatedKeyRow>, AuditError>;

    /// The rows of `tenant` that are in force at `now`, by `not_before` and then `kid`: not
    /// withdrawn, and `verify_until` after `now`. A key whose `not_before` is still ahead is
    /// one of them.
    ///
    /// # Errors
    ///
    /// As [`delegated_key`](Self::delegated_key).
    fn delegated_keys_in_force(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Vec<DelegatedKeyRow>, AuditError>;

    /// Withdraw every row of `tenant` that is in force at `at`, and those whose `verify_until`
    /// passed less than an hour before it, since another clock may be behind. All of them or
    /// none; returns their `kid`s in the order of
    /// [`delegated_keys_in_force`](Self::delegated_keys_in_force). When this returns the
    /// withdrawal is durable. There is no way to withdraw a single key:
    /// a token of one key can be exchanged for one of another, so after a leak all have to go.
    ///
    /// The certificates are not read here, so a row that no longer checks is withdrawn too. A
    /// key whose row is inserted after this call is in force: the caller has to stop making
    /// keys first.
    ///
    /// # Errors
    ///
    /// A store fault. Nothing is withdrawn then, unless the fault was the answer to the commit,
    /// which may have happened. A second call returns only the `kid`s it marks itself, so a
    /// caller that has to name every key first reads the rows in force one hour before `at`,
    /// and withdraws whether or not that read succeeds.
    fn withdraw_delegated_keys(
        &self,
        tenant: &TenantId,
        at: OffsetDateTime,
    ) -> Result<Vec<String>, AuditError>;
}

/// A withdrawal at `at` marks the rows whose `verify_until` is after this.
pub(crate) fn withdrawn_after(at: OffsetDateTime) -> i64 {
    at.unix_timestamp() - WITHDRAW_MARGIN
}

/// The `kid`s of `(not_before, kid)` pairs, in the order of the rows in force.
pub(crate) fn withdrawn_kids(mut keys: Vec<(i64, String)>) -> Vec<String> {
    keys.sort();
    keys.into_iter().map(|(_, kid)| kid).collect()
}

/// The delegated keys of [`MemoryLeaseStore`](crate::MemoryLeaseStore).
#[derive(Debug, Default)]
pub(crate) struct MemoryDelegatedKeys(Mutex<BTreeMap<(TenantId, String), DelegatedKeyRow>>);

impl DelegatedKeysIn for MemoryDelegatedKeys {
    fn insert_delegated_key(
        &self,
        tenant: &TenantId,
        row: &DelegatedKeyRow,
    ) -> Result<bool, AuditError> {
        row.check_new(tenant)?;
        let mut rows = self.0.lock()?;
        let key = (tenant.clone(), row.kid.clone());
        if rows.contains_key(&key) {
            return Ok(false);
        }
        let mut row = row.clone();
        row.created_at = stored_time(row.created_at, "created_at")?;
        rows.insert(key, row);
        Ok(true)
    }

    fn delegated_key(
        &self,
        tenant: &TenantId,
        kid: &str,
    ) -> Result<Option<DelegatedKeyRow>, AuditError> {
        let rows = self.0.lock()?;
        Ok(rows.get(&(tenant.clone(), kid.to_owned())).cloned())
    }

    fn delegated_keys_in_force(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Vec<DelegatedKeyRow>, AuditError> {
        let mut out: Vec<DelegatedKeyRow> = self
            .0
            .lock()?
            .iter()
            .filter(|((t, _), r)| t == tenant && in_force(r, now))
            .map(|(_, r)| r.clone())
            .collect();
        out.sort_by(|a, b| (a.not_before, &a.kid).cmp(&(b.not_before, &b.kid)));
        Ok(out)
    }

    fn withdraw_delegated_keys(
        &self,
        tenant: &TenantId,
        at: OffsetDateTime,
    ) -> Result<Vec<String>, AuditError> {
        let mark = stored_time(at, "withdrawn_at")?;
        let ended = withdrawn_after(at);
        let mut kids = Vec::new();
        for ((t, kid), row) in self.0.lock()?.iter_mut() {
            if t == tenant && row.withdrawn_at.is_none() && row.verify_until > ended {
                row.withdrawn_at = Some(mark);
                kids.push((row.not_before, kid.clone()));
            }
        }
        Ok(withdrawn_kids(kids))
    }
}

fn in_force(row: &DelegatedKeyRow, now: OffsetDateTime) -> bool {
    row.withdrawn_at.is_none() && row.verify_until > now.unix_timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_token::{DelegatedKey, Issuer, IssuerConfig};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    const FROM: i64 = 1_780_000_000;

    fn authority() -> Issuer {
        Issuer::generate(IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
    }

    fn certificate(tenant: &str, node: &str) -> KeyCertificate {
        let at = |s| OffsetDateTime::from_unix_timestamp(s).unwrap();
        authority()
            .certify(
                &DelegatedKey::generate().unwrap(),
                tenant,
                node,
                at(FROM),
                at(FROM + 3600),
                at(FROM + 7200),
            )
            .unwrap()
    }

    fn row() -> DelegatedKeyRow {
        DelegatedKeyRow::new(
            &TenantId::default_tenant(),
            &certificate("default", "node-a"),
            Some(3),
            OffsetDateTime::from_unix_timestamp(FROM).unwrap(),
        )
        .unwrap()
    }

    /// The members of `c` as a JSON array, in the order of the struct.
    fn as_array(c: &KeyCertificate) -> String {
        let array = serde_json::json!([
            c.iss,
            c.tenant,
            c.node,
            c.kid,
            c.x,
            c.not_before,
            c.not_after,
            c.verify_until,
            c.certified_by,
            c.signature
        ])
        .to_string();
        assert_eq!(serde_json::from_str::<KeyCertificate>(&array).unwrap(), *c);
        array
    }

    /// `row` with the member `name` of its certificate set to `value`.
    fn with_member(r: &mut DelegatedKeyRow, name: &str, value: serde_json::Value) {
        let mut v: serde_json::Value = serde_json::from_str(&r.certificate).unwrap();
        v[name] = value;
        r.certificate = v.to_string();
    }

    #[test]
    fn a_row_of_the_stored_form_passes_and_each_column_is_checked() {
        let default = TenantId::default_tenant();
        row().check(&default).unwrap();
        type Edit = Box<dyn Fn(&mut DelegatedKeyRow)>;
        // The message, and a change of the row (and of its certificate, where the certificate
        // would be refused first).
        let bad: Vec<(&str, Edit)> = vec![
            ("kid is not", Box::new(|r| r.kid = String::new())),
            ("kid is not", Box::new(|r| r.kid = "a b".into())),
            ("kid is not", Box::new(|r| r.kid = "x".repeat(65))),
            ("node is not", Box::new(|r| r.node = String::new())),
            ("node is not", Box::new(|r| r.node = "node a".into())),
            ("node is not", Box::new(|r| r.node = "n\u{f6}de".into())),
            ("node is not", Box::new(|r| r.node = "n".repeat(98))),
            ("epoch is not", Box::new(|r| r.epoch = Some(u64::MAX))),
            (
                "certified_by is not",
                Box::new(|r| r.certified_by = String::new()),
            ),
            ("not_before is not", Box::new(|r| r.not_before = -1)),
            ("not_after (", Box::new(|r| r.not_after = r.not_before)),
            (
                "verify_until (",
                Box::new(|r| r.verify_until = r.not_after - 1),
            ),
            (
                "verify_until (",
                Box::new(|r| r.verify_until = MAX_TIME + 1),
            ),
            (
                "certificate (at most",
                Box::new(|r| r.certificate.push_str(&" ".repeat(4096))),
            ),
            (
                "certificate is not",
                Box::new(|r| r.certificate = String::new()),
            ),
            (
                "certificate is not",
                Box::new(|r| r.certificate = "{}".into()),
            ),
            (
                "certificate is not",
                Box::new(|r| with_member(r, "extra", 1.into())),
            ),
            (
                "certificate is not",
                Box::new(|r| r.certificate = as_array(&r.read_certificate().unwrap())),
            ),
            (
                "certificate is not",
                Box::new(|r| r.certificate = r.certificate.replacen('{', "{\"iss\":\"x\",", 1)),
            ),
            (
                "created_at is not",
                Box::new(|r| r.created_at = r.created_at.replace_year(0).unwrap()),
            ),
            (
                "withdrawn_at is not",
                Box::new(|r| r.withdrawn_at = Some(r.created_at.replace_year(-1).unwrap())),
            ),
            (
                "another tenant",
                Box::new(|r| with_member(r, "tenant", "acme".into())),
            ),
            ("another kid", Box::new(|r| r.kid = "other".into())),
            ("another node", Box::new(|r| r.node = "node-b".into())),
            (
                "another certified_by",
                Box::new(|r| r.certified_by = "other".into()),
            ),
            ("another not_before", Box::new(|r| r.not_before += 1)),
            ("another not_after", Box::new(|r| r.not_after += 1)),
            ("another verify_until", Box::new(|r| r.verify_until += 1)),
        ];
        for (what, change) in bad {
            let mut r = row();
            change(&mut r);
            let e = r.check(&default).unwrap_err().to_string();
            assert!(e.contains(what), "{what}: {e}");
        }
        let e = row().check(&TenantId::parse("acme").unwrap()).unwrap_err();
        assert!(e.to_string().contains("another tenant"), "{e}");
    }

    #[test]
    fn the_widest_values_of_the_stored_form_pass() {
        let default = TenantId::default_tenant();
        let mut r = row();
        r.epoch = Some(i64::MAX as u64);
        r.withdrawn_at = Some(r.created_at);
        let text = r.certificate.clone();
        r.certificate = format!("{text}{}", " ".repeat(4096 - text.len()));
        r.check(&default).unwrap();
        r.certificate = format!(" \t\n\r{text}");
        r.check(&default).unwrap();
        let node = format!("{}/{}", "n".repeat(64), "f".repeat(32));
        for node in [node.as_str(), "n"] {
            DelegatedKeyRow::new(
                &default,
                &certificate("default", node),
                None,
                OffsetDateTime::UNIX_EPOCH,
            )
            .unwrap();
        }
    }

    #[test]
    fn the_platform_has_no_delegated_keys() {
        let platform = TenantId::platform();
        let e = DelegatedKeyRow::new(
            &platform,
            &certificate("platform", "node-a"),
            None,
            OffsetDateTime::UNIX_EPOCH,
        )
        .unwrap_err();
        assert!(e.to_string().contains("signs no tokens"), "{e}");
    }

    /// The store does not vouch for a row: a certificate that nobody signed passes its check
    /// and is refused by [`KeyCertificate::verify`].
    #[test]
    fn the_signature_is_not_checked_here() {
        let (kid, pem) = authority().trusted_public_keys().remove(0);
        let der: String = pem.lines().filter(|l| !l.starts_with('-')).collect();
        let raw = STANDARD.decode(der).unwrap()[12..].try_into().unwrap();
        let mut forged = certificate("default", "node-a");
        forged.certified_by = kid;
        let row = DelegatedKeyRow::new(
            &TenantId::default_tenant(),
            &forged,
            None,
            OffsetDateTime::UNIX_EPOCH,
        )
        .unwrap();
        let read = row.read_certificate().unwrap();
        assert_eq!(read, forged);
        assert!(read.verify(&raw).is_err());
    }
}
