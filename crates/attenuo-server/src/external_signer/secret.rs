//! The secret derived from the issuer's key: what the server's DPoP nonces and the digests of
//! subjects in its logs are keyed by.
//!
//! With a key file it is the private key, and with an external signer that is deterministic
//! it is the signer's signature over a fixed message, which only the holder of the key can
//! make (ADR-0035). A signer that signs one message twice with different bytes gives no such
//! secret: it would change at every start and differ between replicas. There the operator
//! gives one, in a file.

use std::path::Path;

use anyhow::Context as _;
use attenuo_token::Issuer;
use zeroize::Zeroizing;

/// The least a file holds, in bytes: 256 bits, when they are random.
const MIN_BYTES: usize = 32;
/// The most a file holds, in bytes.
const MAX_BYTES: u64 = 4096;

/// The secret of `issuer`'s key, or the bytes of the file `path` (`secret_material_path`).
///
/// The file is read as a private key file is: a regular file of the server's user or of root
/// that is not open to others. Its bytes are taken as they are, a newline at the end included,
/// so every replica needs the same file. They are never printed.
///
/// # Errors
///
/// When a deterministic signer gives no signature; when the signer is not deterministic and
/// no file is given; when the signer is deterministic and one is, as it would not be read; and
/// when the file cannot be read, is open to others, or is shorter than [`MIN_BYTES`] or longer
/// than [`MAX_BYTES`].
pub(crate) fn key_secret(
    issuer: &Issuer,
    path: Option<&Path>,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    match (issuer.signs_deterministically(), path) {
        (true, None) => Ok(Zeroizing::new(issuer.secret_material().with_context(
            || {
                format!(
                    "{}: the key's secret material could not be signed",
                    super::section_of(issuer.signer_backend())
                )
            },
        )?)),
        (true, Some(_)) => anyhow::bail!(
            "secret_material_path is set, but the issuer's key gives its own secret material \
             and the file would not be read; remove secret_material_path"
        ),
        (false, None) => anyhow::bail!(
            "the key service that holds the issuer's key signs one message twice with different \
             bytes, so no secret can be derived from its signatures; set secret_material_path \
             to a file of at least {MIN_BYTES} random bytes, the same on every replica"
        ),
        (false, Some(path)) => {
            let at = || format!("secret_material_path {}", path.display());
            let bytes = crate::tls::read_file(path, MAX_BYTES, true)
                .map(Zeroizing::new)
                .map_err(|why| anyhow::anyhow!("{}: {why}", at()))?;
            if bytes.len() < MIN_BYTES {
                anyhow::bail!(
                    "{}: the file holds {} bytes; it must hold at least {MIN_BYTES} random ones",
                    at(),
                    bytes.len()
                );
            }
            Ok(bytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_token::testing::HedgedSigner;
    use attenuo_token::IssuerConfig;
    use std::sync::Arc;

    fn hedged() -> (Issuer, Arc<HedgedSigner>) {
        let signer = Arc::new(HedgedSigner::new());
        let issuer = Issuer::with_external_signer(config(), signer.clone()).unwrap();
        issuer.self_test().unwrap();
        (issuer, signer)
    }

    fn config() -> IssuerConfig {
        IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "https://attenuo.example/mcp".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        }
    }

    fn write(path: &Path, bytes: &[u8], mode: u32) {
        std::fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = mode;
    }

    /// A hedged signer gives no secret of its own: without a file it is refused, and with one
    /// the secret is the file's bytes, the same each time, with nothing signed for it.
    #[test]
    fn a_hedged_signer_needs_the_file() {
        let (issuer, signer) = hedged();
        let asked = signer.calls();
        let e = key_secret(&issuer, None).unwrap_err().to_string();
        assert!(e.contains("set secret_material_path"), "{e}");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        let bytes: Vec<u8> = (0..32u8).chain(*b"\n").collect();
        write(&path, &bytes, 0o600);
        for _ in 0..2 {
            assert_eq!(*key_secret(&issuer, Some(&path)).unwrap(), bytes);
        }
        assert_eq!(signer.calls(), asked);
    }

    /// The file's rules are those of a private key file, and no message shows its bytes.
    #[test]
    fn a_file_that_is_open_short_or_long_is_refused() {
        let (issuer, _) = hedged();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        let refused = |why: &str| {
            let e = format!("{:#}", key_secret(&issuer, Some(&path)).unwrap_err());
            assert!(e.contains(why), "{e}");
            assert!(
                e.contains("secret_material_path") && !e.contains("xxx"),
                "{e}"
            );
        };
        refused("cannot read the file");
        #[cfg(unix)]
        {
            write(&path, &[b'x'; 64], 0o644);
            refused("gives others access");
        }
        write(&path, &[b'x'; 31], 0o600);
        refused("holds 31 bytes");
        write(&path, &[b'x'; 4097], 0o600);
        refused("larger than 4 KiB");
        write(&path, &[b'x'; 4096], 0o600);
        key_secret(&issuer, Some(&path)).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        refused("not a regular file");
    }

    /// A key that gives its own secret takes no file: it would be set and never read.
    #[test]
    fn a_deterministic_key_takes_no_file() {
        let issuer = Issuer::generate(config());
        let own = key_secret(&issuer, None).unwrap();
        assert_eq!(*own, issuer.secret_material().unwrap());
        let e = key_secret(&issuer, Some(Path::new("/secret"))).unwrap_err();
        assert!(e.to_string().contains("remove secret_material_path"), "{e}");
    }
}
