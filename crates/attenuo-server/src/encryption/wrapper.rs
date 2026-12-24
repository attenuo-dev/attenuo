//! The key encryption key (KEK) an `[encryption]` section names (ADR-0040 section 5): the one
//! place that turns the section into an [`attenuo_kms::KeyWrapper`].
//!
//! **Not reachable from a start yet**, as the key ring: `[encryption]` is refused there.

use std::sync::Arc;

use anyhow::Context as _;
use attenuo_kms::{FileWrapper, KeyWrapper};

use crate::config::{EncryptionBackend, EncryptionSection};

/// The KEK of `section`, whose values are checked first. With `backend = "file"` the key file
/// is read here, under the file rules of [`FileWrapper::open`].
///
/// # Errors
///
/// A value of the section that breaks a rule, a key file that cannot be used, and
/// `backend = "vault"`, which is not available yet.
pub fn build_wrapper(section: &EncryptionSection) -> anyhow::Result<Arc<dyn KeyWrapper>> {
    section.check()?;
    match section.backend {
        EncryptionBackend::File => {
            let path = section
                .key_path
                .as_ref()
                .context("[encryption] key_path is required with backend = \"file\"")?;
            let wrapper = FileWrapper::open(path).context("[encryption] key_path")?;
            Ok(Arc::new(wrapper))
        }
        EncryptionBackend::Vault => anyhow::bail!(
            "[encryption] backend = \"vault\" is not available yet: this version wraps keys \
             with backend = \"file\" only"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(text: &str) -> EncryptionSection {
        toml::from_str(text).unwrap()
    }

    #[test]
    #[cfg(unix)]
    fn the_file_backend_is_built_from_its_key_path() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kek");
        crate::encryption::import_check::testing::write_key(&path, 7);
        let of = section(&format!("backend = \"file\"\nkey_path = {path:?}"));
        let wrapper = build_wrapper(&of).unwrap();
        assert_eq!(wrapper.backend(), "file");
        assert_eq!(wrapper.key_ref(), path.display().to_string());

        // The rules of the file backend hold: a file others may read is refused.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = format!("{:#}", build_wrapper(&of).err().unwrap());
        assert!(e.contains("[encryption] key_path"), "{e}");
    }

    #[test]
    fn a_section_that_cannot_be_used_is_refused_with_its_reason() {
        let vault = "backend = \"vault\"\n[vault]\naddress = \"https://vault.internal\"\n\
                     key = \"attenuo\"\ntoken_path = \"/run/vault-token\"";
        for (text, want) in [
            (vault, "not available yet"),
            ("backend = \"file\"", "key_path is required"),
            (
                "backend = \"file\"\nkey_path = \"/no/such/key\"",
                "/no/such/key",
            ),
        ] {
            let e = format!("{:#}", build_wrapper(&section(text)).err().unwrap());
            assert!(e.contains(want), "{e}");
        }
    }
}
