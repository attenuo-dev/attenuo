//! The keys of an encrypted store that `attenuo store import` moves, checked with the KEK of
//! the target's `[encryption]` section (ADR-0040 section 8, plan PR 8).
//!
//! `attenuo-audit` copies the rows and knows no key service; it asks a
//! [`attenuo_audit::KeyCheck`], which is [`KekCheck`] here.
//!
//! **Not reachable yet.** No shipped build takes an encrypted source: it reads no sealed
//! record, so the import refuses the file before it asks for a key. The tests import as a build
//! that does.
//!
//! `attenuo audit verify --open` unwraps the keys of a key bundle with it too ([`KeyUnwrap`]).

use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::open_check::KeyUnwrap;
use attenuo_audit::seal::{Commitment, IndexKey, KeyMaterial, OpenOnlyDek};
use attenuo_audit::{KeyCheck, KeyRefusal, KeyRow, KeyRowPurpose};
use attenuo_core::TenantId;
use attenuo_kms::{ErrorClass, KeyPurpose, KeyWrapper, WrapContext, WrapErrorKind, Wrapped};

use crate::section::EncryptionSection;
use crate::wrapper::build_wrapper;

/// How long one unwrap may take, as the key ring's calls. The whole check has a deadline of its
/// own, the caller's.
const TIMEOUT: Duration = Duration::from_secs(10);

/// The check for the import into a store whose config has the `[encryption]` section
/// `section`: give it to `ImportOptions::key_check`. `None` for a config without the section,
/// with which the import refuses a source that holds keys. `attenuo store import` asks more of the
/// KEK first, that it wraps a key and gives it back, and so makes its check with
/// [`KekCheck::new`].
///
/// The KEK is read here also for a source without keys: a section that could not be used is
/// found before the copy, not at the first start after it.
///
/// # Errors
///
/// As [`build_wrapper`].
pub fn key_check(section: Option<&EncryptionSection>) -> anyhow::Result<Option<Arc<dyn KeyCheck>>> {
    let Some(section) = section else {
        return Ok(None);
    };
    Ok(Some(Arc::new(KekCheck::new(build_wrapper(section)?))))
}

/// Unwraps key rows with one KEK.
pub struct KekCheck {
    wrapper: Arc<dyn KeyWrapper>,
}

impl KekCheck {
    /// The check with the KEK `wrapper`.
    pub fn new(wrapper: Arc<dyn KeyWrapper>) -> Self {
        Self { wrapper }
    }

    fn other_kek(&self, row: &KeyRow, cause: &'static str) -> KeyRefusal {
        KeyRefusal::OtherKek {
            row_backend: row.kek_backend.clone(),
            row_reference: row.kek_ref.clone(),
            backend: self.wrapper.backend().to_owned(),
            reference: self.wrapper.key_ref().to_owned(),
            cause,
        }
    }

    /// The key of `row`, unwrapped by `by` at the latest and not yet held to its commitment.
    ///
    /// Only the backend is compared first. The reference is a name (a path, or a key of a mount)
    /// and binds nothing: the key ring does not look at it, so a server goes on after its key
    /// file was moved, and its rows then name both paths. Whether this is the KEK, the unwrap
    /// says.
    fn unwrap_row(
        &self,
        tenant: &TenantId,
        row: &KeyRow,
        by: Instant,
    ) -> Result<KeyMaterial, KeyRefusal> {
        if row.kek_backend != self.wrapper.backend() {
            return Err(self.other_kek(row, "other_backend"));
        }
        let refused = |cause: &'static str| {
            if row.kek_ref == self.wrapper.key_ref() {
                KeyRefusal::NotUnwrapped { cause }
            } else {
                self.other_kek(row, cause)
            }
        };
        let purpose = match row.purpose {
            KeyRowPurpose::Dek => KeyPurpose::Dek,
            KeyRowPurpose::Index => KeyPurpose::Index,
        };
        let ctx = WrapContext::new(tenant.as_str(), &row.id, purpose)
            .map_err(|_| refused(WrapErrorKind::UnwrapRefused.as_str()))?;
        let wrapped = Wrapped::new(row.kek_version, row.wrapped.clone());
        self.wrapper
            .unwrap(&wrapped, &ctx, by)
            .map(KeyMaterial::from_bytes)
            .map_err(|e| {
                // The key service's own words go to the log only, as the ring's do.
                tracing::debug!(tenant = tenant.as_str(), key = row.id, error = %e,
                    "a stored key does not unwrap");
                let cause = e.kind().as_str();
                match e.class() {
                    ErrorClass::Key => refused(cause),
                    ErrorClass::Service | ErrorClass::Credential => {
                        KeyRefusal::Unavailable { cause }
                    }
                }
            })
    }
}

/// For `attenuo audit verify --open`, whose KEK is the auditor's way to the same key: a copy of the
/// key file has another path. As for the import, only the backend is compared before the KEK is
/// asked.
impl KeyUnwrap for KekCheck {
    fn unwrap_key(&self, tenant: &TenantId, row: &KeyRow) -> Result<KeyMaterial, KeyRefusal> {
        self.unwrap_row(tenant, row, Instant::now() + TIMEOUT)
    }
}

impl KeyCheck for KekCheck {
    fn check(&self, tenant: &TenantId, row: &KeyRow, deadline: Instant) -> Result<(), KeyRefusal> {
        let commitment = Commitment::parse(&row.commitment).map_err(|_| KeyRefusal::OtherKey)?;
        // The key as the ring makes it from a row, so it is held to the commitment by the same
        // code; it is zeroed when it drops, here.
        let material = self.unwrap_row(tenant, row, deadline.min(Instant::now() + TIMEOUT))?;
        match row.purpose {
            KeyRowPurpose::Dek => {
                OpenOnlyDek::new(tenant.as_str(), &row.id, material, &commitment).map(drop)
            }
            KeyRowPurpose::Index => {
                IndexKey::new(tenant.as_str(), &row.id, material, &commitment).map(drop)
            }
        }
        .map_err(|_| KeyRefusal::OtherKey)
    }
}

#[cfg(test)]
mod tests {
    use attenuo_audit::seal::SealingDek;
    use attenuo_audit::{KeyRowState, KeyRowsIn as _, MemoryLeaseStore};
    use attenuo_kms::testing::FakeWrapper;
    use attenuo_kms::WrapErrorKind;
    use time::OffsetDateTime;

    use super::*;

    /// Write a key file of 32 bytes of `byte` at `path`, that only its owner may read.
    #[cfg(unix)]
    fn write_key(path: &std::path::Path, byte: u8) {
        use base64::Engine as _;
        use std::os::unix::fs::PermissionsExt as _;
        let text = base64::engine::general_purpose::STANDARD.encode([byte; 32]);
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn acme() -> TenantId {
        TenantId::parse("acme").unwrap()
    }

    /// A row of `acme` as the ring writes it: `id` wrapped for `purpose` under `kek`.
    fn row(kek: &dyn KeyWrapper, id: &str, purpose: KeyRowPurpose) -> KeyRow {
        let deadline = Instant::now() + TIMEOUT;
        let (material, commitment, of) = match purpose {
            KeyRowPurpose::Dek => {
                let (key, material) = SealingDek::generate("acme", id).unwrap();
                (material, key.commitment().to_string(), KeyPurpose::Dek)
            }
            KeyRowPurpose::Index => {
                let (key, material) = IndexKey::generate("acme", id).unwrap();
                (material, key.commitment().to_string(), KeyPurpose::Index)
            }
        };
        let ctx = WrapContext::new("acme", id, of).unwrap();
        let wrapped = kek.wrap(material.expose(), &ctx, deadline).unwrap();
        KeyRow {
            id: id.into(),
            purpose,
            kek_backend: kek.backend().into(),
            kek_ref: kek.key_ref().into(),
            kek_version: wrapped.kek_version(),
            wrapped: wrapped.as_bytes().to_vec(),
            commitment,
            state: KeyRowState::Active,
            claimed_by: None,
            claimed_epoch: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            retired_at: None,
        }
    }

    fn soon() -> Instant {
        Instant::now() + TIMEOUT
    }

    /// Each way a row can be wrong has its own answer with the cause's fixed name, and none of
    /// them holds the key service's words.
    #[test]
    fn a_row_is_held_to_the_kek_and_to_its_commitment() {
        let kek = Arc::new(FakeWrapper::default());
        let check = KekCheck::new(kek.clone());
        for purpose in [KeyRowPurpose::Dek, KeyRowPurpose::Index] {
            let good = row(&*kek, "k1", purpose);
            MemoryLeaseStore::default()
                .insert_key_row(&acme(), &good)
                .expect("a row the stores take");
            let ask = |tenant: &TenantId, row: &KeyRow| check.check(tenant, row, soon());
            ask(&acme(), &good).unwrap();

            // Another backend is another KEK, which is not asked.
            let before = kek.unwraps();
            let elsewhere = KeyRow {
                kek_backend: "other".into(),
                ..good.clone()
            };
            let other_kek = |row: &KeyRow, cause| {
                Err(KeyRefusal::OtherKek {
                    row_backend: row.kek_backend.clone(),
                    row_reference: row.kek_ref.clone(),
                    backend: kek.backend().into(),
                    reference: kek.key_ref().into(),
                    cause,
                })
            };
            assert_eq!(
                ask(&acme(), &elsewhere),
                other_kek(&elsewhere, "other_backend")
            );
            assert_eq!(kek.unwraps(), before);
            // Another reference is a name: the KEK says whether it is the same one.
            let moved = KeyRow {
                kek_ref: "moved".into(),
                ..good.clone()
            };
            ask(&acme(), &moved).expect("the same KEK under another name");
            let foreign = KeyRow {
                wrapped: vec![0; 16],
                ..moved.clone()
            };
            let refused = ask(&acme(), &foreign);
            assert_eq!(refused, other_kek(&foreign, "unwrap_refused"));
            let text = refused.unwrap_err().to_string();
            assert!(
                text.contains("`moved`") && text.contains(kek.key_ref()),
                "{text}"
            );

            let other = row(&*kek, "k1", purpose);
            let swapped = KeyRow {
                commitment: other.commitment,
                ..good.clone()
            };
            assert_eq!(ask(&acme(), &swapped), Err(KeyRefusal::OtherKey));
            let not_unwrapped = |cause| Err(KeyRefusal::NotUnwrapped { cause });
            // Bound to its tenant and its id.
            let globex = TenantId::parse("globex").unwrap();
            assert_eq!(ask(&globex, &good), not_unwrapped("unwrap_refused"));
            let renamed = KeyRow {
                id: "k2".into(),
                ..good.clone()
            };
            assert_eq!(ask(&acme(), &renamed), not_unwrapped("unwrap_refused"));

            let away = |cause| Err(KeyRefusal::Unavailable { cause });
            for (kind, want, want_moved) in [
                (
                    WrapErrorKind::KeyDisabled,
                    not_unwrapped("key_disabled"),
                    other_kek(&moved, "key_disabled"),
                ),
                (
                    WrapErrorKind::KeyDenied,
                    not_unwrapped("key_denied"),
                    other_kek(&moved, "key_denied"),
                ),
                (
                    WrapErrorKind::KeyNotFound,
                    not_unwrapped("key_not_found"),
                    other_kek(&moved, "key_not_found"),
                ),
                // Nothing is known of the key, whatever the row calls its KEK.
                (WrapErrorKind::Timeout, away("timeout"), away("timeout")),
                (
                    WrapErrorKind::CredentialRefused,
                    away("credential_refused"),
                    away("credential_refused"),
                ),
            ] {
                kek.fail_all(Some(kind));
                assert_eq!(ask(&acme(), &good), want, "{kind}");
                assert_eq!(ask(&acme(), &moved), want_moved, "{kind}");
            }
            kek.fail_all(None);
        }
    }

    /// Notes the deadline of each unwrap.
    #[derive(Default)]
    struct Timed {
        inner: FakeWrapper,
        by: std::sync::Mutex<Vec<Instant>>,
    }

    impl KeyWrapper for Timed {
        fn backend(&self) -> &'static str {
            self.inner.backend()
        }

        fn key_ref(&self) -> &str {
            self.inner.key_ref()
        }

        fn wrap(
            &self,
            key: &[u8; attenuo_kms::KEY_LEN],
            ctx: &WrapContext,
            deadline: Instant,
        ) -> Result<Wrapped, attenuo_kms::WrapError> {
            self.inner.wrap(key, ctx, deadline)
        }

        fn unwrap(
            &self,
            wrapped: &Wrapped,
            ctx: &WrapContext,
            deadline: Instant,
        ) -> Result<zeroize::Zeroizing<[u8; attenuo_kms::KEY_LEN]>, attenuo_kms::WrapError>
        {
            self.by.lock().unwrap().push(deadline);
            self.inner.unwrap(wrapped, ctx, deadline)
        }

        fn rewrap(
            &self,
            wrapped: &Wrapped,
            ctx: &WrapContext,
            deadline: Instant,
        ) -> Result<Wrapped, attenuo_kms::WrapError> {
            self.inner.rewrap(wrapped, ctx, deadline)
        }
    }

    /// A call ends after its own time, or with the caller's whole check when that is sooner.
    #[test]
    fn a_call_has_its_own_time_within_that_of_the_whole_check() {
        let kek = Arc::new(Timed::default());
        let check = KekCheck::new(kek.clone());
        let good = row(&*kek, "k1", KeyRowPurpose::Dek);
        let start = Instant::now();
        let near = start + Duration::from_secs(3);
        check.check(&acme(), &good, near).unwrap();
        let far = start + Duration::from_secs(3600);
        check.check(&acme(), &good, far).unwrap();
        let by = kek.by.lock().unwrap();
        assert_eq!(by[0], near);
        let own = by[1] - start;
        assert!(own >= TIMEOUT && own < TIMEOUT * 6, "{own:?}");
    }

    /// For the auditor: the key comes back whatever name its KEK has here, and only for the
    /// tenant, the id and the purpose it was wrapped for.
    #[test]
    #[cfg(unix)]
    fn a_key_unwraps_for_its_own_tenant_id_and_purpose_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kek");
        write_key(&path, 7);
        let kek = Arc::new(attenuo_kms::FileWrapper::open(&path).unwrap());
        let check = KekCheck::new(kek.clone());
        for purpose in [KeyRowPurpose::Dek, KeyRowPurpose::Index] {
            let mut good = row(&*kek, "k1", purpose);
            good.kek_ref = "/etc/attenuo/kek".into();
            let material = check.unwrap_key(&acme(), &good).unwrap();
            let commitment = Commitment::parse(&good.commitment).unwrap();
            let same = match purpose {
                KeyRowPurpose::Dek => {
                    OpenOnlyDek::new("acme", "k1", material, &commitment).map(drop)
                }
                KeyRowPurpose::Index => {
                    IndexKey::new("acme", "k1", material, &commitment).map(drop)
                }
            };
            same.unwrap();

            let other_purpose = match purpose {
                KeyRowPurpose::Dek => KeyRowPurpose::Index,
                KeyRowPurpose::Index => KeyRowPurpose::Dek,
            };
            let globex = TenantId::parse("globex").unwrap();
            let (mut renamed, mut turned) = (good.clone(), good.clone());
            renamed.id = "k2".into();
            turned.purpose = other_purpose;
            for (tenant, row) in [(&globex, &good), (&acme(), &renamed), (&acme(), &turned)] {
                let e = check.unwrap_key(tenant, row).err();
                let cause = "unwrap_refused";
                assert!(
                    matches!(&e, Some(KeyRefusal::OtherKek { cause: c, .. }) if *c == cause),
                    "{row:?}"
                );
            }
            // A row of another backend is not tried with this one.
            good.kek_backend = "vault".into();
            let e = check.unwrap_key(&acme(), &good).err().unwrap();
            assert!(matches!(e, KeyRefusal::OtherKek { .. }), "{e}");
        }
    }
}
