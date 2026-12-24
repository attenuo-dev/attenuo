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
use attenuo_kms::{ErrorClass, KeyPurpose, KeyWrapper, WrapContext, Wrapped};

use super::wrapper::build_wrapper;
use crate::config::EncryptionSection;

/// How long one unwrap may take, as the key ring's calls.
const TIMEOUT: Duration = Duration::from_secs(10);

/// The check for the import into a store whose config has the `[encryption]` section
/// `section`: give it to `ImportOptions::key_check`. `None` for a config without the section,
/// with which the import refuses a source that holds keys.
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

    /// The refusal of a row that another KEK than this one wrapped.
    fn other_kek(&self) -> KeyRefusal {
        KeyRefusal::OtherKek {
            backend: self.wrapper.backend().to_owned(),
            reference: self.wrapper.key_ref().to_owned(),
        }
    }
}

/// For `attenuo audit verify --open`, whose KEK is the auditor's way to the same key. Its
/// reference can be another one than the row's: a copy of the key file has another path. So
/// only the backend is compared here, and the KEK says the rest.
impl KeyUnwrap for KekCheck {
    fn unwrap_key(&self, tenant: &TenantId, row: &KeyRow) -> Result<KeyMaterial, KeyRefusal> {
        if row.kek_backend != self.wrapper.backend() {
            return Err(self.other_kek());
        }
        let purpose = match row.purpose {
            KeyRowPurpose::Dek => KeyPurpose::Dek,
            KeyRowPurpose::Index => KeyPurpose::Index,
        };
        let ctx = WrapContext::new(tenant.as_str(), &row.id, purpose)
            .map_err(|_| KeyRefusal::NotUnwrapped)?;
        let wrapped = Wrapped::new(row.kek_version, row.wrapped.clone());
        self.wrapper
            .unwrap(&wrapped, &ctx, Instant::now() + TIMEOUT)
            .map(KeyMaterial::from_bytes)
            .map_err(|e| {
                // The key service's own words go to the log only, as the ring's do.
                tracing::debug!(tenant = tenant.as_str(), key = row.id, error = %e,
                    "a stored key does not unwrap");
                match e.class() {
                    ErrorClass::Key => KeyRefusal::NotUnwrapped,
                    ErrorClass::Service | ErrorClass::Credential => KeyRefusal::Unavailable,
                }
            })
    }
}

impl KeyCheck for KekCheck {
    fn check(&self, tenant: &TenantId, row: &KeyRow) -> Result<(), KeyRefusal> {
        let (backend, reference) = (self.wrapper.backend(), self.wrapper.key_ref());
        if row.kek_backend != backend || row.kek_ref != reference {
            return Err(self.other_kek());
        }
        let commitment = Commitment::parse(&row.commitment).map_err(|_| KeyRefusal::OtherKey)?;
        // The key as the ring makes it from a row, so it is held to the commitment by the same
        // code; it is zeroed when it drops, here.
        let material = self.unwrap_key(tenant, row)?;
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
pub(crate) mod testing {
    /// Write a key file of 32 bytes of `byte` at `path`, that only its owner may read.
    pub(crate) fn write_key(path: &std::path::Path, byte: u8) {
        use base64::Engine as _;
        let text = base64::engine::general_purpose::STANDARD.encode([byte; 32]);
        std::fs::write(path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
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

    /// Each way a row can be wrong has its own answer, and none of them holds the key
    /// service's words.
    #[test]
    fn a_row_is_held_to_the_kek_and_to_its_commitment() {
        let kek = Arc::new(FakeWrapper::default());
        let check = KekCheck::new(kek.clone());
        for purpose in [KeyRowPurpose::Dek, KeyRowPurpose::Index] {
            let good = row(&*kek, "k1", purpose);
            MemoryLeaseStore::default()
                .insert_key_row(&acme(), &good)
                .expect("a row the stores take");
            check.check(&acme(), &good).unwrap();

            for (backend, reference) in [("other", kek.key_ref()), (kek.backend(), "other")] {
                let moved = KeyRow {
                    kek_backend: backend.into(),
                    kek_ref: reference.into(),
                    ..good.clone()
                };
                let e = check.check(&acme(), &moved).unwrap_err();
                assert!(matches!(e, KeyRefusal::OtherKek { .. }), "{e}");
            }
            let other = row(&*kek, "k1", purpose);
            let swapped = KeyRow {
                commitment: other.commitment,
                ..good.clone()
            };
            assert_eq!(check.check(&acme(), &swapped), Err(KeyRefusal::OtherKey));
            // Bound to its tenant and its id.
            let globex = TenantId::parse("globex").unwrap();
            assert_eq!(check.check(&globex, &good), Err(KeyRefusal::NotUnwrapped));
            let renamed = KeyRow {
                id: "k2".into(),
                ..good.clone()
            };
            assert_eq!(
                check.check(&acme(), &renamed),
                Err(KeyRefusal::NotUnwrapped)
            );

            for (kind, want) in [
                (WrapErrorKind::KeyDenied, KeyRefusal::NotUnwrapped),
                (WrapErrorKind::KeyNotFound, KeyRefusal::NotUnwrapped),
                (WrapErrorKind::Timeout, KeyRefusal::Unavailable),
                (WrapErrorKind::CredentialRefused, KeyRefusal::Unavailable),
            ] {
                kek.fail_all(Some(kind));
                assert_eq!(check.check(&acme(), &good), Err(want), "{kind}");
            }
            kek.fail_all(None);
        }
    }

    /// For the auditor: the key comes back whatever name its KEK has here, and only for the
    /// tenant, the id and the purpose it was wrapped for.
    #[test]
    #[cfg(unix)]
    fn a_key_unwraps_for_its_own_tenant_id_and_purpose_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kek");
        testing::write_key(&path, 7);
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
                assert_eq!(e, Some(KeyRefusal::NotUnwrapped), "{row:?}");
            }
            // A row of another backend is not tried with this one.
            good.kek_backend = "vault".into();
            let e = check.unwrap_key(&acme(), &good).err().unwrap();
            assert!(matches!(e, KeyRefusal::OtherKek { .. }), "{e}");
        }
    }
}
