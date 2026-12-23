//! `attenuo audit verify --file ... --open --keys <bundle> --kms <file>`: opens every sealed
//! entry of the files offline and says whether it opens (ADR-0040 section 8). The checks are
//! [`attenuo_audit::open_check`]'s; the KEK is the one the `--kms` file names, used with the
//! caller's own identity.
//!
//! Nothing that was opened is printed or written: the answer is counts, seqs and key ids.

use std::io::Read as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use attenuo_audit::key_bundle::{KeyBundle, MAX_BUNDLE_BYTES};
use attenuo_audit::open_check::{check_bundle, open_exports, NotOpened, OpenReport};
use attenuo_audit::Export;
use attenuo_core::TenantId;
use attenuo_kms::process::{mark_not_dumpable, Dumpable};
use attenuo_kms::read_private_file;
use attenuo_server::config::EncryptionSection;
use attenuo_server::encryption::import_check::KekCheck;
use attenuo_server::encryption::wrapper::build_wrapper;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::render;

/// The longest `--kms` file.
const MAX_KMS_FILE_BYTES: u64 = 64 * 1024;

/// How long all the calls of the key service together may take. One call has a bound of its
/// own (10 seconds).
const BUDGET: Duration = Duration::from_secs(30 * 60);

/// The `--kms` file: one `[encryption]` section and nothing else.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KmsFile {
    encryption: EncryptionSection,
}

/// What `--open` was given, read and checked. No key was read yet.
pub(crate) struct Opening {
    bundle: KeyBundle,
    section: EncryptionSection,
}

impl Opening {
    /// Read `--keys` and `--kms`.
    pub(crate) fn read(keys: &Path, kms: &Path) -> Result<Self> {
        let bundle = read_bundle(keys).with_context(|| format!("--keys {}", keys.display()))?;
        let section = read_kms(kms).with_context(|| format!("--kms {}", kms.display()))?;
        Ok(Self { bundle, section })
    }

    /// Refuse a bundle that is not of these files, before anything else is asked of anybody.
    pub(crate) fn check(&self, tenant: &TenantId, exports: &[&Export]) -> Result<()> {
        Ok(check_bundle(tenant, exports, &self.bundle)?)
    }

    /// Open every sealed entry of `exports`, which verified as one log of `tenant`. The key
    /// encryption key is read or asked for only when there is a sealed entry.
    pub(crate) fn run(&self, tenant: &TenantId, exports: &[&Export]) -> Result<OpenReport> {
        let sealed = exports
            .iter()
            .flat_map(|e| &e.entries)
            .any(|e| e.is_sealed());
        if !sealed {
            return Ok(OpenReport {
                ok: true,
                sealed_entries: 0,
                opened: 0,
                not_opened: Vec::new(),
                keys_asked: 0,
            });
        }
        // Before the first key is in this process.
        match mark_not_dumpable().context("keeping this process out of core dumps")? {
            Dumpable::Marked | Dumpable::Unsupported => {}
        }
        // The calls block: they are made off the threads that drive this program's I/O.
        tokio::task::block_in_place(|| {
            let kek = KekCheck::new(build_wrapper(&self.section).context("--kms")?);
            Ok(open_exports(tenant, exports, &self.bundle, &kek, BUDGET)?)
        })
    }
}

fn read_bundle(path: &Path) -> Result<KeyBundle> {
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_BUNDLE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    let text = String::from_utf8(bytes).context("not text")?;
    Ok(KeyBundle::parse(&text)?)
}

/// The `[encryption]` section of the `--kms` file. Whoever can write this file says where the
/// keys are sent to be unwrapped and with which credential, so it is held to the rules of the
/// key file: this account's own, or root's, and open to nobody else.
fn read_kms(path: &Path) -> Result<EncryptionSection> {
    let bytes = read_private_file(path, MAX_KMS_FILE_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| anyhow::anyhow!("not text"))?;
    let file: KmsFile = toml::from_str(text).map_err(|e| {
        let line = e.span().map_or(1, |s| {
            1 + text.as_bytes()[..s.start.min(text.len())]
                .iter()
                .filter(|b| **b == b'\n')
                .count()
        });
        // The reader's own message only where it names a key of the file, not a value: a
        // credential pasted into the wrong place is not repeated on a terminal.
        let why = match e.message() {
            m if m.starts_with("unknown field") || m.starts_with("missing field") => m,
            _ => "it does not read",
        };
        anyhow::anyhow!(
            "line {line}: {why}: the file holds one [encryption] section, as the server's \
             config has it, and nothing else"
        )
    })?;
    file.encryption.check()?;
    Ok(file.encryption)
}

/// The member `open` of the JSON report. `None` when the files did not verify, so that nothing
/// was opened.
pub(crate) fn report_json(report: Option<&OpenReport>) -> Result<Value> {
    Ok(match report {
        Some(r) => serde_json::to_value(r)?,
        None => json!({
            "ok": false,
            "skipped": "the files do not verify, so no key was asked for",
        }),
    })
}

/// The lines of the text report.
pub(crate) fn report_lines(report: Option<&OpenReport>) -> Vec<String> {
    let Some(r) = report else {
        return vec![
            "opened: nothing. The files do not verify, so no key was asked for".to_owned(),
        ];
    };
    if r.sealed_entries == 0 {
        return vec!["opened: nothing. No entry of the files is sealed".to_owned()];
    }
    let mut out = vec![format!(
        "opened: {} of {} sealed entries open under their keys and match their clear headers",
        r.opened, r.sealed_entries
    )];
    for n in &r.not_opened {
        out.push(format!(
            "NOT opened: {} entries, the first at seq {} (key `{}`): {}",
            n.entries,
            n.first_seq,
            render::escape_controls(&n.first_key),
            why(n.class)
        ));
    }
    out
}

/// Why, and what to do about it.
fn why(class: NotOpened) -> &'static str {
    match class {
        NotOpened::NotInBundle => {
            "the key bundle does not have the key. Export the keys again: a bundle holds the \
             keys of the time it was made"
        }
        NotOpened::NoKeyRecord => {
            "no file given holds the audit record of the key, so nothing signed says which key \
             it must be. Give the archive that holds it too"
        }
        NotOpened::KekRefused => {
            "the key encryption key of --kms does not unwrap the key. It is another one, or \
             your identity may not use it, or the wrapped key was changed"
        }
        NotOpened::KeyServiceAway => {
            "the key service of --kms did not answer, or refused your credential. Nothing is \
             known of these entries: run the command again"
        }
        NotOpened::DoesNotMatch => {
            "the key is not the one the audit log recorded: its commitment or its purpose in \
             the bundle, or the unwrapped key itself, is another"
        }
        NotOpened::DoesNotOpen => {
            "the key is the recorded one, and the entry does not open under it or does not hold \
             the record its header describes"
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// The mark is on the process before the KEK is read: here the key file is not even there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn the_process_is_marked_before_the_first_key() {
        let dir = tempfile::tempdir().unwrap();
        let golden = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/sealed-logs/sealed.jsonl");
        let export = attenuo_audit::parse_export(&std::fs::read_to_string(golden).unwrap());
        let export = export.unwrap();
        let default = TenantId::default_tenant();
        let at = time::OffsetDateTime::UNIX_EPOCH;
        let key_path = dir.path().join("none");
        let section = format!("backend = \"file\"\nkey_path = {key_path:?}");
        let opening = Opening {
            bundle: KeyBundle::new(default.clone(), at, Vec::new()).unwrap(),
            section: toml::from_str(&section).unwrap(),
        };
        let e = opening.run(&default, &[&export]).unwrap_err();
        assert!(format!("{e:#}").contains("key_path"), "{e:#}");
        assert_eq!(attenuo_kms::process::is_dumpable(), Some(false));
    }
}
