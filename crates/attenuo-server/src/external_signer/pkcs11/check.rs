//! What `[issuer.pkcs11]` says, checked before anything is opened.

use std::path::Path;

use super::super::limits;
use super::SECTION;
use crate::config::{Pkcs11Mechanism, Pkcs11SignerSection, TokenSigning};

/// Most `max_sessions`. Each is a thread, and HSMs have few sessions for all their clients.
const MAX_SESSIONS: u32 = 32;
/// The least `max_message_bytes`: below it not even the tokens of a short chain are signed, so
/// a smaller number is a mistake.
const MIN_MESSAGE_BYTES: u64 = 1024;
/// The longest token label, in bytes: the field of `CK_TOKEN_INFO`, padded with blanks.
const LABEL_BYTES: usize = 32;
/// The longest serial number of a token, as [`LABEL_BYTES`].
const SERIAL_BYTES: usize = 16;

/// The parts of the section that are another type here than in the file.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Checked {
    /// `module_sha256`.
    pub(super) module_sha256: [u8; 32],
    /// `key_id`.
    pub(super) key_id: Option<Vec<u8>>,
    /// `max_message_bytes`.
    pub(super) max_message: Option<usize>,
}

/// Check the section as the file states it (nothing is read or loaded).
///
/// # Errors
///
/// A `module_path` that is not absolute; a `module_sha256` that is not 64 lower-case hex
/// digits; an empty or too long `slot_label` or `slot_serial`; neither `key_label` nor
/// `key_id`, or an empty or ill-formed one; no `mechanism` or no `token_signing`, or one that
/// is not built yet; an empty `pin_path`; an `expected_kids` entry that is not a `kid`; a wait,
/// a rate, a number of sessions or a message limit out of bounds.
pub(super) fn check(c: &Pkcs11SignerSection) -> anyhow::Result<Checked> {
    let at = SECTION;
    if !c.module_path.is_absolute() {
        anyhow::bail!(
            "{at} module_path must be an absolute path: the module is code that runs in the \
             server, and which file that is must not depend on the working directory"
        );
    }
    let digest = &c.module_sha256;
    let lower_hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    let module_sha256 = Some(digest)
        .filter(|d| d.bytes().all(lower_hex))
        .and_then(|d| hex::decode(d).ok())
        .and_then(|d| <[u8; 32]>::try_from(d).ok())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "{at} module_sha256 must be the SHA-256 of the module's file as 64 lower-case hex \
                 digits, as `sha256sum` prints it"
            )
        })?;
    padded_text("slot_label", &c.slot_label, LABEL_BYTES)?;
    if let Some(serial) = &c.slot_serial {
        padded_text("slot_serial", serial, SERIAL_BYTES)?;
    }
    if c.key_label.is_none() && c.key_id.is_none() {
        anyhow::bail!(
            "{at}: set key_label, key_id or both to say which private key of the token signs"
        );
    }
    if c.key_label.as_ref().is_some_and(String::is_empty) {
        anyhow::bail!("{at} key_label is empty; leave it out to choose the key by key_id alone");
    }
    let key_id = match &c.key_id {
        None => None,
        Some(id) => Some(
            hex::decode(id)
                .ok()
                .filter(|id| !id.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("{at} key_id must be the key's CKA_ID in hex, such as \"01\"")
                })?,
        ),
    };
    match c.mechanism {
        Some(Pkcs11Mechanism::Eddsa) => {}
        Some(Pkcs11Mechanism::CloudHsmEddsa) => anyhow::bail!(
            "{at} mechanism = \"cloudhsm_eddsa\" is not supported yet: AWS CloudHSM signs \
             Ed25519 with a mechanism of its own, and gives such a key's type and public key in \
             another form than PKCS#11 3.0. Only \"eddsa\" can be used"
        ),
        None => anyhow::bail!(
            "{at} mechanism is not set. It is never guessed: write \"eddsa\" for CKM_EDDSA of \
             PKCS#11 3.0 (\"cloudhsm_eddsa\" for AWS CloudHSM is not supported yet)"
        ),
    }
    match c.token_signing {
        Some(TokenSigning::Direct) => {}
        Some(TokenSigning::Delegated) => anyhow::bail!(
            "{at} token_signing = \"delegated\" is not built yet: only \"direct\" can be used, \
             where the HSM signs every token"
        ),
        None => anyhow::bail!(
            "{at} token_signing is not set. Write \"direct\": the HSM signs every token \
             (\"delegated\", where it certifies short-lived keys that sign them, is not built \
             yet)"
        ),
    }
    if c.pin_path == Path::new("") {
        anyhow::bail!("{at} pin_path must name a file");
    }
    limits::check_expected_kids(at, &c.expected_kids)?;
    limits::check_wait(at, c.timeout_ms, c.max_attempts)?;
    limits::check_rate(
        at,
        c.max_signatures_per_second,
        ", or be left out for no limit",
    )?;
    if c.max_sessions == 0 || c.max_sessions > MAX_SESSIONS {
        anyhow::bail!("{at} max_sessions must be 1 to {MAX_SESSIONS}");
    }
    if c.max_message_bytes.is_some_and(|m| m < MIN_MESSAGE_BYTES) {
        anyhow::bail!(
            "{at} max_message_bytes must be at least {MIN_MESSAGE_BYTES}, or be left out when \
             the HSM has no limit"
        );
    }
    Ok(Checked {
        module_sha256,
        key_id,
        max_message: c
            .max_message_bytes
            .map(|m| usize::try_from(m).unwrap_or(usize::MAX)),
    })
}

/// A text that a token holds in a field of `most` bytes, padded with blanks: blanks at its end
/// are never seen, so a value that has them matches nothing.
fn padded_text(key: &str, value: &str, most: usize) -> anyhow::Result<()> {
    if value.is_empty() || value.len() > most || value.ends_with(' ') {
        anyhow::bail!(
            "{SECTION} {key} must be 1 to {most} bytes with no blank at its end: it is compared \
             with the token's own, whose padding is taken off"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn section() -> Pkcs11SignerSection {
        let text = super::super::tests::SECTION_TOML;
        Config::from_toml(text).unwrap().issuer.pkcs11.unwrap()
    }

    fn refused(change: impl FnOnce(&mut Pkcs11SignerSection), why: &str) {
        let mut c = section();
        change(&mut c);
        let e = check(&c).unwrap_err().to_string();
        assert!(e.starts_with(SECTION) && e.contains(why), "{e}");
    }

    #[test]
    fn a_good_section_passes() {
        let mut c = section();
        assert_eq!(
            check(&c).unwrap(),
            Checked {
                module_sha256: [0; 32],
                key_id: None,
                max_message: None
            }
        );
        c.key_id = Some("01aF".into());
        c.max_message_bytes = Some(16_000);
        c.max_sessions = 32;
        let checked = check(&c).unwrap();
        assert_eq!(checked.key_id, Some(vec![0x01, 0xaf]));
        assert_eq!(checked.max_message, Some(16_000));
    }

    #[test]
    fn the_module_is_named_exactly() {
        refused(|c| c.module_path = "lib/hsm.so".into(), "absolute path");
        for bad in ["", "00", &"A".repeat(64), &"g".repeat(64), &"0".repeat(63)] {
            refused(|c| c.module_sha256 = bad.into(), "64 lower-case hex");
        }
    }

    #[test]
    fn the_token_and_the_key_are_named() {
        for bad in ["", "hsm ", &"x".repeat(33)] {
            refused(|c| c.slot_label = bad.into(), "slot_label must be");
        }
        refused(|c| c.slot_serial = Some("x".repeat(17)), "slot_serial must");
        refused(|c| c.key_label = None, "set key_label, key_id or both");
        refused(|c| c.key_label = Some(String::new()), "key_label is empty");
        for bad in ["", "1", "0x01", "zz"] {
            refused(|c| c.key_id = Some(bad.into()), "CKA_ID in hex");
        }
        refused(|c| c.pin_path = "".into(), "pin_path");
    }

    /// Neither has a default, and what is not built is refused by name.
    #[test]
    fn the_mechanism_and_what_signs_tokens_are_stated() {
        refused(|c| c.mechanism = None, "mechanism is not set");
        refused(
            |c| c.mechanism = Some(Pkcs11Mechanism::CloudHsmEddsa),
            "not supported yet",
        );
        refused(|c| c.token_signing = None, "Write \"direct\"");
        refused(
            |c| c.token_signing = Some(TokenSigning::Delegated),
            "not built yet",
        );
    }

    #[test]
    fn the_bounds_hold() {
        refused(|c| c.expected_kids = vec!["x".into()], "is not a kid");
        refused(|c| c.timeout_ms = 2_501, "more than 2500 ms");
        refused(|c| c.max_attempts = 0, "max_attempts must be");
        refused(|c| c.max_signatures_per_second = Some(4), "at least 5");
        for bad in [0, 33] {
            refused(|c| c.max_sessions = bad, "max_sessions must be 1 to 32");
        }
        refused(|c| c.max_message_bytes = Some(1023), "at least 1024");
    }
}
