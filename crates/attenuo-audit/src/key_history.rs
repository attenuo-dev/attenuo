//! The key history: the table `key_history`, which says from when on a key signed the audit
//! chain or the tokens of a tenant. The configuration names only the keys of now, and a key
//! that a key service holds may be gone from it while the log still needs it.
//!
//! **Rows are events, and are only added.** A period begins at a row and ends at the next row
//! of its kind, so no row is ever changed: a row with an end would lose it at every crash, and
//! would need a right to change rows. The triggers of both stores and the grants of the
//! runtime role on Postgres refuse every other change.
//!
//! **The order is that of `n`, never that of `at`.** `n` counts 1, 2, 3 ... per tenant; `at` is
//! a server's clock, which may have been ahead or behind.
//!
//! **A row is not to be trusted on its own.** Rows are not signed: whoever can write the store
//! can add one. A row makes no key trusted; only the configuration does. The store checks that
//! `kid` is the digest of `public_key` ([`KeyHistoryRow::check`]), which finds a mistake and
//! not an attack.
//!
//! **A read shows what is there, not that it is all.** A row that is missing between two others,
//! or in front of the first, is an error. Whether rows are missing after the last one, or the
//! whole history, the table alone cannot say: no count of them is kept anywhere else. The
//! audit log is signed and its checkpoints name their keys, so a server that relies on the
//! history compares the two.
//!
//! [`KeyHistoryIn`] is what a store implements. Every method names its tenant, the platform
//! included, which has an audit chain of its own. The memory, SQLite and Postgres audit logs
//! implement it; the conformance suite runs the same cases on each
//! (`tests/conformance/cases/key_history.rs`). No server uses it yet.

use std::collections::BTreeMap;
use std::sync::Mutex;

use attenuo_core::TenantId;
use attenuo_token::Issuer;

use crate::error::AuditError;
use crate::key_rows::valid_key_id;

/// The schema version that adds the table, in SQLite and in Postgres.
pub const KEY_HISTORY_SCHEMA: u32 = 29;

/// The most rows a tenant's history holds, which the schema of both stores says too. One or two
/// are added per change of a key or of the way tokens are signed: at two a day it takes 13 years,
/// so a history this long is a fault and not a use. A full one takes no further row until the
/// owner of the database has shortened it (`docs/design/server.md`, "Repairing the key history").
pub const KEY_HISTORY_MAX: usize = 10_000;

/// The word of `source` for a private key read from a file. Every other word, also one this
/// build does not know, is a key service or a device outside the server.
pub const KEY_SOURCE_FILE: &str = "file";

/// What to do about a history that is not as a server leaves it.
const WAY_OUT: &str = "no server leaves a key history like this: take its rows from a backup, or \
                       repair the history as the owner of the database (docs/design/server.md, \
                       \"Repairing the key history\")";

/// The longest word of `source`.
const MAX_SOURCE: usize = 32;
/// The last second of the year 9999, the last one a stored time can name.
const MAX_TIME: i64 = 253_402_300_799;

/// What a row of the key history says of its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyHistoryEvent {
    /// The key signs the audit chain from here on.
    Audit,
    /// The key signed something the log holds, at a time that is not known, and the key
    /// service itself lists it as another version of the key. Refused for a key file
    /// ([`KEY_SOURCE_FILE`]), which no service lists.
    AuditBefore,
    /// An operator dropped the audit key although the log still names it. Refused for a key
    /// file: only a key outside the server is required for as long as the log names it.
    AuditDropped,
    /// The issuer key signs tokens itself from here on.
    TokensDirect,
    /// The issuer key certifies delegated token keys from here on, and signs no token itself.
    TokensDelegated,
}

impl KeyHistoryEvent {
    /// Every event.
    pub const ALL: [Self; 5] = [
        Self::Audit,
        Self::AuditBefore,
        Self::AuditDropped,
        Self::TokensDirect,
        Self::TokensDelegated,
    ];

    /// The value of the `event` column.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::AuditBefore => "audit_before",
            Self::AuditDropped => "audit_dropped",
            Self::TokensDirect => "tokens_direct",
            Self::TokensDelegated => "tokens_delegated",
        }
    }

    /// Whether the event is of the key that signs tokens, not of the audit chain's.
    pub fn is_tokens(self) -> bool {
        matches!(self, Self::TokensDirect | Self::TokensDelegated)
    }

    /// The event of an `event` column's value.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for a word this build does not know: a newer version of attenuo
    /// wrote it, and to read past it could hide the end of a period.
    pub fn parse(word: &str) -> Result<Self, AuditError> {
        Self::ALL
            .into_iter()
            .find(|e| e.as_str() == word)
            .ok_or_else(|| {
                AuditError::Storage(format!(
                    "the key history holds the event {:?}, which this version of attenuo does \
                     not know: a newer version wrote it; run that version or a newer one",
                    word.chars().take(64).collect::<String>()
                ))
            })
    }
}

/// One row of `key_history`, without its tenant (every method of [`KeyHistoryIn`] names it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHistoryRow {
    /// The row's number in its tenant's history: 1, 2, 3 ... without a gap.
    pub n: u64,
    /// What the row says.
    pub event: KeyHistoryEvent,
    /// The key's `kid`: the digest of `public_key` ([`Issuer::public_key_id`]).
    pub kid: String,
    /// The raw Ed25519 public key.
    pub public_key: [u8; 32],
    /// Where the private key is: `file`, `vault`, `gcp_kms`, `aws_kms` or `pkcs11`, or a word
    /// of a newer version, 1 to 32 of `a-z 0-9 _`. See [`KeyHistoryRow::is_external`].
    pub source: String,
    /// When the row was made, Unix seconds, by the clock of the server that made it.
    pub at: i64,
    /// The longest lifetime of a token or an approval in force then, in seconds: at least 1,
    /// and set in the rows of tokens only ([`KeyHistoryEvent::is_tokens`]).
    pub longest: Option<u64>,
    /// Whether the log had records but no history when this row was made: the key is in use
    /// now, and nothing is known of the time before.
    pub first_known: bool,
    /// The leader epoch of the writer on Postgres, filled in by the store when the row is
    /// added; `None` on a store without one.
    pub epoch: Option<u64>,
}

fn invalid(what: &str) -> AuditError {
    AuditError::Storage(format!(
        "a key history row's {what} is not of the stored form"
    ))
}

impl KeyHistoryRow {
    /// The row `n` of the key `public_key`, whose `kid` is derived from it, for a writer. The
    /// epoch is left out: the store fills it in.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when the row is not of the stored form
    /// ([`KeyHistoryRow::check`]).
    pub fn new(
        n: u64,
        event: KeyHistoryEvent,
        public_key: [u8; 32],
        source: &str,
        at: i64,
        longest: Option<u64>,
        first_known: bool,
    ) -> Result<Self, AuditError> {
        let row = Self {
            n,
            event,
            kid: Issuer::public_key_id(public_key),
            public_key,
            source: source.to_owned(),
            at,
            longest,
            first_known,
            epoch: None,
        };
        row.check()?;
        Ok(row)
    }

    /// Whether the private key is outside the server: every source but
    /// [`KEY_SOURCE_FILE`], so also a word this build does not know.
    pub fn is_external(&self) -> bool {
        self.source != KEY_SOURCE_FILE
    }

    /// Whether the row is one a store may hold: every column of the form the schema checks,
    /// and `kid` the digest of `public_key`. The guard of the table on Postgres compares the two
    /// as well; SQLite has no SHA-256, so there only this does. Every store checks a row with
    /// this before it writes it and after it read it.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] naming the first thing that is wrong.
    pub fn check(&self) -> Result<(), AuditError> {
        if self.n == 0 {
            return Err(invalid("n (from 1 on)"));
        }
        if self.n > max_rows() {
            return Err(too_long());
        }
        if !valid_key_id(&self.kid) {
            return Err(invalid("kid"));
        }
        if self.kid != Issuer::public_key_id(self.public_key) {
            return Err(AuditError::Storage(format!(
                "the key history row {} names the key {} and holds the public key of another",
                self.n, self.kid
            )));
        }
        if !valid_source(&self.source) {
            return Err(invalid("source (1 to 32 of a-z, 0-9 and _)"));
        }
        if !self.is_external()
            && matches!(
                self.event,
                KeyHistoryEvent::AuditBefore | KeyHistoryEvent::AuditDropped
            )
        {
            return Err(invalid(
                "source (a key file has no audit_before and no audit_dropped)",
            ));
        }
        if !(0..=MAX_TIME).contains(&self.at) {
            return Err(invalid("at"));
        }
        if self.longest.is_some() != self.event.is_tokens() {
            return Err(invalid(
                "longest (set in the rows of tokens, and only there)",
            ));
        }
        if self
            .longest
            .is_some_and(|l| l == 0 || i64::try_from(l).map_or(true, |l| l > MAX_TIME))
        {
            return Err(invalid("longest"));
        }
        if self.epoch.is_some_and(|e| i64::try_from(e).is_err()) {
            return Err(invalid("epoch"));
        }
        Ok(())
    }
}

/// Whether `source` is a word of the stored form.
fn valid_source(source: &str) -> bool {
    (1..=MAX_SOURCE).contains(&source.len())
        && source
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn big(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn max_rows() -> u64 {
    u64::try_from(KEY_HISTORY_MAX).unwrap_or(u64::MAX)
}

fn too_long() -> AuditError {
    AuditError::Storage(format!(
        "the key history of a tenant holds at most {KEY_HISTORY_MAX} rows, so no further row \
         is taken until the owner of the database has shortened it (docs/design/server.md, \
         \"Repairing the key history\")"
    ))
}

/// A row as a store reads it, before it is known to be of the stored form.
#[derive(Debug, Clone)]
pub(crate) struct StoredRow {
    pub(crate) n: i64,
    pub(crate) event: String,
    pub(crate) kid: String,
    pub(crate) public_key: Vec<u8>,
    pub(crate) source: String,
    pub(crate) at: i64,
    pub(crate) longest: Option<i64>,
    /// 0 or 1.
    pub(crate) first_known: i64,
    pub(crate) epoch: Option<i64>,
}

impl StoredRow {
    /// The row, when it is one a store may hold ([`KeyHistoryRow::check`]).
    pub(crate) fn row(self) -> Result<KeyHistoryRow, AuditError> {
        let number = |v: i64, what: &str| u64::try_from(v).map_err(|_| invalid(what));
        let optional = |v: Option<i64>, what: &str| v.map(|v| number(v, what)).transpose();
        let row = KeyHistoryRow {
            n: number(self.n, "n")?,
            event: KeyHistoryEvent::parse(&self.event)?,
            kid: self.kid,
            public_key: self
                .public_key
                .try_into()
                .map_err(|_| invalid("public_key (32 bytes)"))?,
            source: self.source,
            at: self.at,
            longest: optional(self.longest, "longest")?,
            first_known: match self.first_known {
                0 => false,
                1 => true,
                _ => return Err(invalid("first_known (0 or 1)")),
            },
            epoch: optional(self.epoch, "epoch")?,
        };
        row.check()?;
        Ok(row)
    }
}

/// The text of `e` without the words every storage error begins with, to be put into another.
fn text_of(e: &AuditError) -> String {
    match e {
        AuditError::Storage(what) => what.clone(),
        other => other.to_string(),
    }
}

/// The most rows a read asks the database for: one past [`KEY_HISTORY_MAX`], which tells a
/// history that is too long from a full one.
pub(crate) fn read_limit() -> i64 {
    big(KEY_HISTORY_MAX).saturating_add(1)
}

/// Refuse the `count` rows a read of `tenant`'s history gave, before any is looked at, when
/// there are more than [`KEY_HISTORY_MAX`].
fn check_count(tenant: &TenantId, count: usize) -> Result<(), AuditError> {
    if count > KEY_HISTORY_MAX {
        return Err(AuditError::Storage(format!(
            "the key history of tenant {tenant} holds more than {KEY_HISTORY_MAX} rows and is \
             not read; {WAY_OUT}"
        )));
    }
    Ok(())
}

/// The history of `tenant` as a read gives it: `rows`, in the order of `n`, are 1, 2, 3 ... and
/// each is of the stored form. The stores refuse a row that leaves a gap, so a gap is a store
/// changed behind its back, and a row that is gone may have been the one that ends a period.
/// Rows that are missing after the last one do not show here (module docs).
///
/// An error names the tenant, the row and what to do. A row whose columns cannot be read at
/// all is an `Err` of `rows`.
pub(crate) fn whole(
    tenant: &TenantId,
    rows: Vec<Result<StoredRow, AuditError>>,
) -> Result<Vec<KeyHistoryRow>, AuditError> {
    check_count(tenant, rows.len())?;
    rows.into_iter()
        .zip(1u64..)
        .map(|(row, n)| {
            let bad = |e: &AuditError| {
                AuditError::Storage(format!(
                    "row {n} of the key history of tenant {tenant} cannot be used: {}; {WAY_OUT}",
                    text_of(e)
                ))
            };
            let row = row.map_err(|e| bad(&e))?;
            if u64::try_from(row.n) != Ok(n) {
                return Err(AuditError::Storage(format!(
                    "the key history of tenant {tenant} has no row {n}, and row {} stands in its \
                     place; {WAY_OUT}",
                    row.n
                )));
            }
            // Its own way out: a build that knows the event.
            KeyHistoryEvent::parse(&row.event).map_err(|e| {
                AuditError::Storage(format!(
                    "row {n} of the key history of tenant {tenant} cannot be used: {}",
                    text_of(&e)
                ))
            })?;
            row.row().map_err(|e| bad(&e))
        })
        .collect()
}

/// Refuse `rows` that a store may not add to the history of `tenant`: one not of the stored
/// form ([`KeyHistoryRow::check`]), one that brings an epoch, or numbers with a gap. Nothing is
/// asked of the database yet.
pub(crate) fn check_new(tenant: &TenantId, rows: &[KeyHistoryRow]) -> Result<(), AuditError> {
    in_order(rows).map_err(|e| {
        AuditError::Storage(format!(
            "nothing is added to the key history of tenant {tenant}: {}",
            text_of(&e)
        ))
    })
}

fn in_order(rows: &[KeyHistoryRow]) -> Result<(), AuditError> {
    let mut before: Option<u64> = None;
    for row in rows {
        row.check()?;
        if row.epoch.is_some() {
            return Err(invalid("epoch (the store fills it in)"));
        }
        if before.is_some_and(|b| row.n != b + 1) {
            return Err(invalid("n (one more than the row before it)"));
        }
        before = Some(row.n);
    }
    Ok(())
}

/// Refuse rows whose first number is not the one after `highest`, the last row of `tenant`'s
/// history in the transaction that is to add them.
pub(crate) fn check_next(tenant: &TenantId, highest: i64, first: u64) -> Result<(), AuditError> {
    if u64::try_from(highest).ok().and_then(|h| h.checked_add(1)) == Some(first) {
        return Ok(());
    }
    Err(AuditError::Storage(format!(
        "the key history of tenant {tenant} ends at row {highest}, so row {first} is not added: \
         another writer may have come first; read the history again"
    )))
}

/// The key history of the tenants (module docs). A method reads or adds only rows of the
/// tenant it names, the platform included.
///
/// No method changes or deletes a row.
///
/// # Errors
///
/// Every method can fail on a store fault. A row read back that [`KeyHistoryRow::check`]
/// refuses is [`AuditError::Storage`].
pub trait KeyHistoryIn: Send + Sync {
    /// The rows of `tenant` that the table holds, in the order of `n`. On Postgres the read is
    /// not fenced: a standby reads the history too.
    ///
    /// Rows that are missing after the last one, or a history that is empty and should not be,
    /// do not show in the answer. A caller that relies on it compares it with the audit log.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for a history of more than [`KEY_HISTORY_MAX`] rows, for one
    /// with a row missing before another, for a row not of the stored form and for an event
    /// this build does not know. It names the tenant, the row and what to do. A store fault.
    fn key_history(&self, tenant: &TenantId) -> Result<Vec<KeyHistoryRow>, AuditError>;

    /// Add `rows` to the history of `tenant`, all of them or none. Their numbers go on from
    /// the last row there is, so a writer that read a history another writer has added to
    /// since is refused. No rows is no write. When this returns `Ok` the rows are durable, so a
    /// key that signs only after the call is never found without its row.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for rows that are not of the stored form, that bring an epoch,
    /// or whose numbers do not go on from the last row, with nothing written; the fence's
    /// refusals on Postgres; a store fault. After a fault that was the answer to the commit
    /// the rows may be there: read the history again.
    fn add_key_history(&self, tenant: &TenantId, rows: &[KeyHistoryRow]) -> Result<(), AuditError>;

    /// Whether a checkpoint that is still retained, or a prune anchor, of `tenant`'s chain
    /// names `kid` as its signer, verified or not. For the default tenant the log is what
    /// [`AuditLog::signing_kids`](crate::AuditLog::signing_kids) reads, from the same floor:
    /// also the tenants' chains that the store's own signer signs. For another tenant it is
    /// that tenant's chain.
    ///
    /// `signing_kids` on Postgres gives only keys that this handle trusts, so it never names a
    /// key that the configuration has lost; this does. It proves nothing of who signed: any
    /// writer of the store can name a key.
    ///
    /// # Errors
    ///
    /// As `signing_kids`; a store fault.
    fn log_names_signer(&self, tenant: &TenantId, kid: &str) -> Result<bool, AuditError>;
}

/// The key history of [`MemoryAudit`](crate::MemoryAudit).
#[derive(Debug, Default)]
pub(crate) struct MemoryKeyHistory(Mutex<BTreeMap<TenantId, Vec<KeyHistoryRow>>>);

impl MemoryKeyHistory {
    pub(crate) fn read(&self, tenant: &TenantId) -> Result<Vec<KeyHistoryRow>, AuditError> {
        Ok(self.0.lock()?.get(tenant).cloned().unwrap_or_default())
    }

    pub(crate) fn add(&self, tenant: &TenantId, rows: &[KeyHistoryRow]) -> Result<(), AuditError> {
        check_new(tenant, rows)?;
        let Some(first) = rows.first() else {
            return Ok(());
        };
        let mut all = self.0.lock()?;
        // As the length: the numbers are 1, 2, 3 ...
        let highest = all.get(tenant).map_or(0, |h| big(h.len()));
        check_next(tenant, highest, first.n)?;
        all.entry(tenant.clone())
            .or_default()
            .extend_from_slice(rows);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(n: u64) -> KeyHistoryRow {
        KeyHistoryRow::new(
            n,
            KeyHistoryEvent::TokensDirect,
            [7; 32],
            "vault",
            1_780_000_000,
            Some(900),
            true,
        )
        .unwrap()
    }

    #[test]
    fn a_row_of_the_stored_form_passes_and_each_column_is_checked() {
        row(1).check().unwrap();
        type Edit = fn(&mut KeyHistoryRow);
        let bad: &[(&str, Edit)] = &[
            ("n (from", |r| r.n = 0),
            ("at most 10000 rows", |r| r.n = 10_001),
            ("kid is not", |r| r.kid = String::new()),
            ("kid is not", |r| r.kid = "a b".into()),
            ("public key of another", |r| r.public_key[0] ^= 1),
            ("public key of another", |r| {
                r.kid = Issuer::public_key_id([8; 32]);
            }),
            ("source (", |r| r.source = String::new()),
            ("source (", |r| r.source = "Vault".into()),
            ("source (", |r| r.source = "aws-kms".into()),
            ("source (", |r| r.source = "x".repeat(33)),
            ("a key file has no", |r| {
                (r.event, r.longest) = (KeyHistoryEvent::AuditBefore, None);
                r.source = KEY_SOURCE_FILE.into();
            }),
            ("a key file has no", |r| {
                (r.event, r.longest) = (KeyHistoryEvent::AuditDropped, None);
                r.source = KEY_SOURCE_FILE.into();
            }),
            ("at is not", |r| r.at = -1),
            ("at is not", |r| r.at = MAX_TIME + 1),
            ("longest (set", |r| r.longest = None),
            ("longest (set", |r| r.event = KeyHistoryEvent::Audit),
            ("longest is not", |r| r.longest = Some(0)),
            ("longest is not", |r| r.longest = Some(u64::MAX)),
            ("epoch is not", |r| r.epoch = Some(u64::MAX)),
        ];
        for (what, change) in bad {
            let mut r = row(1);
            change(&mut r);
            let e = r.check().unwrap_err().to_string();
            assert!(e.contains(what), "{what}: {e}");
        }
    }

    /// The two events a key file cannot have are fine for a key service, and the other three for
    /// both. A row that does not check is not made at all.
    #[test]
    fn a_new_row_is_checked_and_an_event_goes_with_its_source() {
        for event in KeyHistoryEvent::ALL {
            let longest = event.is_tokens().then_some(900);
            let make = |source: &str, longest| {
                KeyHistoryRow::new(1, event, [7; 32], source, 5, longest, false)
            };
            make("vault", longest).unwrap();
            let of_a_service = matches!(
                event,
                KeyHistoryEvent::AuditBefore | KeyHistoryEvent::AuditDropped
            );
            assert_eq!(
                make(KEY_SOURCE_FILE, longest).is_err(),
                of_a_service,
                "{event:?}"
            );
            assert!(make("Vault", longest).is_err(), "{event:?}");
            let other = if longest.is_some() { None } else { Some(900) };
            assert!(make("vault", other).is_err(), "{event:?}");
        }
    }

    #[test]
    fn the_widest_values_of_the_stored_form_pass() {
        let mut r = row(10_000);
        r.at = MAX_TIME;
        r.longest = Some(MAX_TIME.unsigned_abs());
        r.epoch = Some(i64::MAX.unsigned_abs());
        r.source = "z".repeat(32);
        r.check().unwrap();
        r.at = 0;
        r.longest = Some(1);
        r.source = "0".into();
        r.check().unwrap();
    }

    #[test]
    fn every_source_but_a_file_is_external_also_an_unknown_one() {
        for source in ["vault", "gcp_kms", "aws_kms", "pkcs11", "a_new_service_9"] {
            let mut r = row(1);
            r.source = source.into();
            r.check().unwrap();
            assert!(r.is_external(), "{source}");
        }
        let mut r = row(1);
        r.source = "file".into();
        assert!(!r.is_external());
    }

    #[test]
    fn an_event_reads_back_and_an_unknown_one_names_the_version_problem() {
        for e in KeyHistoryEvent::ALL {
            assert_eq!(KeyHistoryEvent::parse(e.as_str()).unwrap(), e);
        }
        for word in ["", "Audit", "audit_paused"] {
            let e = KeyHistoryEvent::parse(word).unwrap_err().to_string();
            assert!(e.contains("a newer version wrote it"), "{word}: {e}");
        }
        let e = KeyHistoryEvent::parse(&"x".repeat(500)).unwrap_err();
        assert!(e.to_string().len() < 300, "{e}");
    }

    #[test]
    fn a_batch_with_a_gap_or_an_epoch_is_refused() {
        let t = TenantId::parse("acme").unwrap();
        check_new(&t, &[]).unwrap();
        check_new(&t, &[row(4), row(5)]).unwrap();
        for rows in [
            vec![row(1), row(3)],
            vec![row(1), row(1)],
            vec![row(2), row(1)],
        ] {
            let e = check_new(&t, &rows).unwrap_err().to_string();
            assert!(e.contains("tenant acme"), "{rows:?}: {e}");
        }
        let mut r = row(1);
        r.epoch = Some(3);
        let e = check_new(&t, &[r]).unwrap_err();
        assert!(e.to_string().contains("epoch"), "{e}");
    }

    fn stored(n: i64) -> StoredRow {
        let r = row(1);
        StoredRow {
            n,
            event: r.event.as_str().into(),
            kid: r.kid,
            public_key: r.public_key.to_vec(),
            source: r.source,
            at: r.at,
            longest: Some(900),
            first_known: 1,
            epoch: None,
        }
    }

    #[test]
    fn a_history_that_is_too_long_or_has_a_gap_is_not_read() {
        let t = TenantId::parse("acme").unwrap();
        let read = |numbers: std::ops::RangeInclusive<i64>| {
            whole(&t, numbers.map(|n| Ok(stored(n))).collect())
        };
        assert_eq!(read(1..=10_000).unwrap().len(), KEY_HISTORY_MAX);
        let e = read(1..=10_001).unwrap_err().to_string();
        assert!(e.contains("more than 10000 rows"), "{e}");
        assert!(e.contains("tenant acme") && e.contains(WAY_OUT), "{e}");
        assert_eq!(whole(&t, vec![Ok(stored(1))]).unwrap(), [row(1)]);
        for (numbers, missing) in [
            (vec![2], 1),
            (vec![1, 3], 2),
            (vec![-1, 1], 1),
            (vec![0, 1], 1),
            (vec![1, 1], 2),
        ] {
            let rows = numbers.iter().map(|n| Ok(stored(*n))).collect();
            let e = whole(&t, rows).unwrap_err().to_string();
            assert!(
                e.contains(&format!("tenant acme has no row {missing},")) && e.contains(WAY_OUT),
                "{numbers:?}: {e}"
            );
        }
        assert!(check_next(&t, i64::MAX, 0).is_err());
        assert!(check_next(&t, -1, 0).is_err());
    }

    /// Every error of a row that was read names the tenant and the row, and says what to do.
    #[test]
    fn an_error_of_a_read_names_the_row_and_the_way_out() {
        let t = TenantId::platform();
        type Edit = fn(&mut StoredRow);
        let bad: &[(&str, Edit)] = &[
            ("kid", |r| r.kid = "a b".into()),
            ("public key of another", |r| r.public_key[0] ^= 1),
            ("public_key", |r| r.public_key.push(0)),
            ("source", |r| r.source = "Vault".into()),
            ("at is", |r| r.at = -1),
            ("longest", |r| r.longest = Some(-1)),
            ("longest", |r| r.longest = None),
            ("first_known", |r| r.first_known = 7),
            ("first_known", |r| r.first_known = -1),
            ("epoch", |r| r.epoch = Some(-1)),
            ("a newer version", |r| r.event = "audit_paused".into()),
        ];
        let place = "row 2 of the key history of tenant platform";
        for (what, change) in bad {
            let mut second = stored(2);
            change(&mut second);
            let e = whole(&t, vec![Ok(stored(1)), Ok(second)]).unwrap_err();
            let e = e.to_string();
            assert!(e.contains(what) && e.contains(place), "{what}: {e}");
            // A newer build, not a repair, for an event this one does not know.
            assert_eq!(e.contains(WAY_OUT), *what != "a newer version", "{e}");
        }
        let unreadable = AuditError::Storage("the column n is no number".into());
        let e = whole(&t, vec![Ok(stored(1)), Err(unreadable)]).unwrap_err();
        let e = e.to_string();
        assert!(e.contains("no number") && e.contains(place), "{e}");
        assert!(e.contains(WAY_OUT), "{e}");
        for (first, known) in [(0, false), (1, true)] {
            let mut r = stored(1);
            r.first_known = first;
            assert_eq!(r.row().unwrap().first_known, known);
        }
    }
}
