//! The CA certificates that Vault's certificate, or another service's, is checked against, from a
//! PEM file (a `ca_pem_path` of the config). The server reads each of its `ca_pem_path` files
//! with the same code.

use std::io::Read as _;
use std::path::Path;

/// Largest `ca_pem_path` file read: 1 MiB. A file needs only the CAs of its own setting, but a
/// whole system bundle (about 250 KiB) still fits, so a file that worked before this limit
/// keeps working.
pub const MAX_CA_FILE_BYTES: u64 = 1024 * 1024;

/// The bytes of a `ca_pem_path` file: a regular file of at most [`MAX_CA_FILE_BYTES`],
/// checked before reading and again while reading, in case it grows in between.
///
/// # Errors
///
/// A message, without the path (callers name it).
pub fn read(path: &Path) -> Result<Vec<u8>, String> {
    let unreadable = |e: std::io::Error| format!("cannot read the file ({e})");
    let too_big = || {
        format!(
            "the file is larger than {} MiB; keep only the CA certificates this setting needs",
            MAX_CA_FILE_BYTES / (1024 * 1024)
        )
    };
    let file = std::fs::File::open(path).map_err(unreadable)?;
    let meta = file.metadata().map_err(unreadable)?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    if meta.len() > MAX_CA_FILE_BYTES {
        return Err(too_big());
    }
    let mut pem = Vec::new();
    file.take(MAX_CA_FILE_BYTES + 1)
        .read_to_end(&mut pem)
        .map_err(unreadable)?;
    if pem.len() as u64 > MAX_CA_FILE_BYTES {
        return Err(too_big());
    }
    Ok(pem)
}

/// Every `CERTIFICATE` block of `pem`, the bytes of such a file. Other blocks (a private key,
/// say) are ignored.
///
/// # Errors
///
/// A message, without the path (callers name it), when it is not PEM or holds no certificate.
pub fn certificates(pem: &[u8]) -> Result<Vec<reqwest::Certificate>, String> {
    if pem.iter().all(u8::is_ascii_whitespace) {
        return Err("the file is empty; it must hold PEM CA certificates".into());
    }
    let certs = reqwest::Certificate::from_pem_bundle(pem)
        .map_err(|e| format!("not a PEM certificate file ({e})"))?;
    if certs.is_empty() {
        return Err("no PEM certificate (-----BEGIN CERTIFICATE-----) in the file".into());
    }
    Ok(certs)
}
