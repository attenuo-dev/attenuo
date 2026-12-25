//! The key under which the server shows what it knows of a tenant's secret files.
//!
//! A server compares the files of its tenants by the SHA-256 of each. The SHA-256 of a file
//! that holds a secret stays in the process: what leaves it (an answer, a record, a row) is the
//! HMAC-SHA256 that [`TenantFileKey::shown`] gives.
//!
//! **The key** is derived with HKDF-SHA256, under a label of its own, from `value_key` of
//! `budget_meta`: 32 random bytes the first migration writes and nothing replaces but an import
//! into a schema no server has used, which brings the source's. So it is there before the store
//! is used, every node on one store has the same one, a restart and a change of the signing
//! keys leave it as it is, and a backup or an import takes it along. Another store has another
//! key: what two stores show cannot be compared.
//!
//! On a store with customer-held keys `value_key` is stored sealed ([`crate::hmac_keys`]): it is
//! not opened for this key, so such a store gives none. A server with tenancy on has no
//! customer-held keys.

use attenuo_core::TenantId;
use aws_lc_rs::{hkdf, hmac};

use crate::error::AuditError;

/// The HKDF label of the key.
const KEY_LABEL: &[u8] = b"attenuo/tenant-files/v1";
/// The first part of what the key authenticates.
const FILE_LABEL: &[u8] = b"attenuo-tenant-file-v1";

/// The key under which a store's tenant files are shown: made from the store's own random key.
#[derive(Clone)]
pub struct TenantFileKey(hmac::Key);

/// Nothing of the key.
impl std::fmt::Debug for TenantFileKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TenantFileKey(..)")
    }
}

impl TenantFileKey {
    /// The key of the store that keeps `store_key`, 32 random bytes that stay as long as the
    /// store does (`value_key` in the stores of this crate).
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when the derivation gives no key.
    pub fn derive(store_key: &[u8; 32]) -> Result<Self, AuditError> {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(store_key);
        let key = prk
            .expand(&[KEY_LABEL], hmac::HMAC_SHA256)
            .map_err(|_| AuditError::Storage("the key of the tenants' files".into()))?;
        Ok(Self(key.into()))
    }

    /// The key of the store whose `value_key` is the text `hex`, as `budget_meta` holds it.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when it is not 32 bytes in hex, also when it is sealed; the text
    /// is not in the message.
    pub(crate) fn of_stored(hex: &str) -> Result<Self, AuditError> {
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(hex, &mut *key)
            .map_err(|_| AuditError::Storage("value_key is not 32 bytes in clear hex".into()))?;
        Self::derive(&key)
    }

    /// What is shown of the file `name` of `tenant` whose content has the SHA-256 `sha256`:
    /// HMAC-SHA256, in lower-case hex, over a label, the tenant's name, the file's name and the
    /// SHA-256, each after its length (8 bytes, big-endian). The names are in it, so one content
    /// in two files, or in two tenants, gives two values.
    #[must_use]
    pub fn shown(&self, tenant: &TenantId, name: &str, sha256: &[u8; 32]) -> String {
        let mut mac = hmac::Context::with_key(&self.0);
        for part in [
            FILE_LABEL,
            tenant.as_str().as_bytes(),
            name.as_bytes(),
            sha256,
        ] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        hex::encode(mac.sign())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant(name: &str) -> TenantId {
        TenantId::parse(name).unwrap()
    }

    /// The value is the HMAC of the documented bytes under the documented key, made here from
    /// HMAC alone: a change of either would change what every store shows.
    #[test]
    fn the_shown_value_is_as_documented() {
        let sign = |key: &[u8], parts: &[&[u8]]| {
            let mut c = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
            for p in parts {
                c.update(p);
            }
            c.sign()
        };
        let store_key = [7u8; 32];
        // RFC 5869 with no salt and one block of output.
        let prk = sign(&[0; 32], &[&store_key]);
        let key = sign(prk.as_ref(), &[b"attenuo/tenant-files/v1", &[1]]);
        let sha = [9u8; 32];
        let want = sign(
            key.as_ref(),
            &[
                &[0, 0, 0, 0, 0, 0, 0, 22],
                b"attenuo-tenant-file-v1",
                &[0, 0, 0, 0, 0, 0, 0, 4],
                b"acme",
                &[0, 0, 0, 0, 0, 0, 0, 5],
                b"token",
                &[0, 0, 0, 0, 0, 0, 0, 32],
                &sha,
            ],
        );
        let key = TenantFileKey::of_stored(&hex::encode(store_key)).unwrap();
        let shown = key.shown(&tenant("acme"), "token", &sha);
        assert_eq!(shown, hex::encode(want));
        assert_eq!(shown.len(), 64);
        assert_eq!(format!("{key:?}"), "TenantFileKey(..)");
    }

    /// The store's key, the tenant, the file's name and its content each decide the value, and
    /// a letter moved from one name to the other does too.
    #[test]
    fn every_part_decides_the_shown_value() {
        let key = TenantFileKey::derive(&[7; 32]).unwrap();
        let other = TenantFileKey::derive(&[8; 32]).unwrap();
        let sha = [9u8; 32];
        let all = [
            key.shown(&tenant("acme"), "token", &sha),
            other.shown(&tenant("acme"), "token", &sha),
            key.shown(&tenant("beta"), "token", &sha),
            key.shown(&tenant("acme"), "hmac", &sha),
            key.shown(&tenant("acme"), "token", &[8; 32]),
            key.shown(&tenant("acmet"), "oken", &sha),
        ];
        let distinct: std::collections::BTreeSet<&String> = all.iter().collect();
        assert_eq!(distinct.len(), all.len(), "{all:?}");
        for bad in ["", "not hex", &"7".repeat(62), &"z".repeat(64)] {
            let refused = TenantFileKey::of_stored(bad).unwrap_err().to_string();
            assert!(
                refused.contains("value_key is not 32 bytes in clear hex"),
                "{refused}"
            );
        }
    }
}
