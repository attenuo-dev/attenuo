//! `attenuo audit verify --file ... --open --keys <bundle> --kms <file>`: opens every sealed
//! entry of the files offline and says whether it opens (ADR-0040 section 8). The checks are
//! [`attenuo_audit::open_check`]'s; the KEK is the one the `--kms` file names, used with the
//! caller's own identity.
//!
//! The files are verified first, and their report is printed whatever `--keys`, `--kms` or the
//! KEK then says: [`Opened`] is what is added to it. Nothing that was opened is printed or
//! written: the answer is counts, seqs and key ids.
//!
//! On Unix only: the rules of the `--kms` file cannot be checked elsewhere, and there it is
//! refused ([`read_private_file`]).

use std::io::Read as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use attenuo_audit::key_bundle::{KeyBundle, MAX_BUNDLE_BYTES};
use attenuo_audit::open_check::{
    check_bundle, open_exports, KeyUnwrap, NotOpened, NotOpenedEntries, OpenReport, VerifiedExport,
};
use attenuo_audit::seal::KeyMaterial;
use attenuo_audit::{KeyRefusal, KeyRow};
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

/// How long all the calls of the key service together may take, in minutes. One call has a bound
/// of its own (10 seconds).
const BUDGET_MINUTES: u64 = 30;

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

    /// Open every sealed entry of `exports`, which verified as one log of `tenant`. The bundle
    /// is held to the files first; then the key encryption key is read, and it is read or asked
    /// for only when there is a sealed entry.
    pub(crate) fn run(
        &self,
        tenant: &TenantId,
        exports: &[VerifiedExport<'_>],
    ) -> Result<OpenReport> {
        check_bundle(tenant, exports, &self.bundle).context("--keys")?;
        let budget = Duration::from_secs(BUDGET_MINUTES * 60);
        if !exports.iter().any(VerifiedExport::is_sealed) {
            // No key is needed. The key records of the files are held against each other all
            // the same.
            let report = open_exports(tenant, exports, &self.bundle, &NoKek, budget)?;
            return Ok(report);
        }
        // Before the first key is in this process.
        let mark = mark_not_dumpable().context("keeping this process out of core dumps")?;
        if let Some(notice) = not_marked(mark) {
            errln!("{notice}");
        }
        // The calls block: they are made off the threads that drive this program's I/O.
        tokio::task::block_in_place(|| {
            let kek = KekCheck::new(build_wrapper(&self.section).context("--kms")?);
            Ok(open_exports(tenant, exports, &self.bundle, &kek, budget)?)
        })
    }
}

/// In the place of the KEK where no entry is sealed: no key is asked for, and none is given.
struct NoKek;

impl KeyUnwrap for NoKek {
    fn unwrap_key(&self, _: &TenantId, _: &KeyRow) -> Result<KeyMaterial, KeyRefusal> {
        Err(KeyRefusal::Unavailable {
            cause: "unavailable",
        })
    }
}

/// What to say of a process that holds keys and could not be marked.
fn not_marked(mark: Dumpable) -> Option<&'static str> {
    match mark {
        Dumpable::Marked => None,
        Dumpable::Unsupported => Some(
            "warning: this system has no way to keep a process out of core dumps and away from \
             the debuggers of its own account: while the command runs, its memory holds keys and \
             opened records",
        ),
    }
}

/// What came of `--open`, beside the report of the checks without a key.
pub(crate) enum Opened {
    /// The files did not verify, so no key was asked for.
    Skipped,
    /// The files verified, and `--keys`, `--kms` or the KEK could not be used: why.
    Unusable(anyhow::Error),
    /// The sealed entries were opened, or not.
    Done(OpenReport),
}

impl Opened {
    /// Whether every sealed entry opened and no records of a key disagree.
    pub(crate) fn ok(&self) -> bool {
        matches!(self, Self::Done(report) if report.ok)
    }

    /// The member `open` of the JSON report.
    pub(crate) fn json(&self) -> Result<Value> {
        Ok(match self {
            Self::Skipped => json!({
                "ok": false,
                "skipped": "the files do not verify, so no key was asked for",
            }),
            Self::Unusable(why) => json!({ "ok": false, "error": format!("{why:#}") }),
            Self::Done(report) => serde_json::to_value(report)?,
        })
    }

    /// The lines of the text report.
    pub(crate) fn lines(&self) -> Vec<String> {
        match self {
            Self::Skipped => {
                vec!["opened: nothing. The files do not verify, so no key was asked for".into()]
            }
            Self::Unusable(why) => vec![format!(
                "NOT opened: the files verify, and nothing says whether their sealed entries \
                 open: {}",
                render::escape_controls(&format!("{why:#}"))
            )],
            Self::Done(report) => report_lines(report),
        }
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

/// The lines of the text report on what was opened.
fn report_lines(r: &OpenReport) -> Vec<String> {
    let mut out = vec![match r.sealed_entries {
        0 => "opened: nothing. No entry of the files is sealed".to_owned(),
        sealed => format!(
            "opened: {} of {sealed} sealed entries open under their keys and match their clear \
             headers",
            r.opened
        ),
    }];
    for n in &r.not_opened {
        out.push(format!(
            "NOT opened: {} entries, the first at seq {} (key `{}`): {}",
            n.entries,
            n.first_seq,
            render::escape_controls(&n.first_key),
            why(n, r.from_genesis)
        ));
    }
    if let Some(d) = &r.records_disagree {
        out.push(format!(
            "key records DISAGREE: {} keys have audit records that do not say the same of them, \
             the first at seq {} (key `{}`). The server signs no checkpoint over such a record",
            d.keys,
            d.first_seq,
            render::escape_controls(&d.first_key)
        ));
    }
    out
}

/// Why, and what to do about it. `from_genesis`: the files start at the chain's first entry.
fn why(n: &NotOpenedEntries, from_genesis: bool) -> String {
    match n.class {
        NotOpened::NotInBundle => {
            "the key bundle does not have the key. Export the keys again: a bundle holds the \
             keys of the time it was made"
        }
        NotOpened::NoKeyRecord => match (from_genesis, n.record_seq) {
            (false, None) => {
                "no file given holds the audit record of the key, so nothing signed says which \
                 key it must be. Give the archive that holds it too"
            }
            (false, Some(seq)) => {
                return format!(
                    "the audit record of that key is at seq {seq}, above the last checkpoint and \
                     after the entry, so it does not vouch for it. Give the archive that holds \
                     the key's first record"
                )
            }
            (true, seq) => {
                let found = match seq {
                    Some(seq) => format!("the audit record of that key is at seq {seq}, after"),
                    None => "no audit record of that key comes before".to_owned(),
                };
                return format!(
                    "{found} the entry. The server writes a key's record before it seals \
                     anything under the key, and these files start at seq 1, so no archive \
                     helps: treat the entry as one the server did not write"
                );
            }
        },
        NotOpened::KekRefused => {
            "the key encryption key of --kms does not unwrap the key. It is another one, or \
             your identity may not use it, or the wrapped key was changed"
        }
        NotOpened::KeyServiceAway => {
            "the key service of --kms did not answer, or refused your credential. Nothing is \
             known of these entries: run the command again"
        }
        NotOpened::TimeUsedUp => {
            return format!(
                "the calls of the key service together took the {BUDGET_MINUTES} minutes they \
                 may take, so the rest of the keys were not asked for. Nothing is known of these \
                 entries. A new run starts from the beginning: give fewer files at a time, or \
                 find out why the key service is slow"
            )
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
    .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A system that cannot mark the process is said to be one, and one that did is not.
    #[test]
    fn a_process_that_cannot_be_marked_is_told_of() {
        assert_eq!(not_marked(Dumpable::Marked), None);
        let said = not_marked(Dumpable::Unsupported).unwrap();
        assert!(said.starts_with("warning: ") && said.contains("core dumps"));
        assert!(!said.contains('\n'), "one line");
    }

    /// The time that ran out is not told as a key service that is away, and names its bound.
    #[test]
    fn a_time_used_up_names_the_bound() {
        let entries = |class| NotOpenedEntries {
            class,
            entries: 1,
            first_seq: 3,
            first_key: "dek-1".into(),
            record_seq: None,
        };
        let why = |n: NotOpenedEntries| why(&n, false);
        let said = why(entries(NotOpened::TimeUsedUp));
        assert!(said.contains("the 30 minutes"), "{said}");
        assert!(!said.contains("did not answer"), "{said}");
        let said = why(entries(NotOpened::KeyServiceAway));
        assert!(
            said.contains("did not answer") && !said.contains("minutes"),
            "{said}"
        );
    }

    /// An entry with no record of its key before it: an archive can hold the record only where
    /// the files do not start at the chain's first entry.
    #[test]
    fn an_archive_is_asked_for_only_where_one_can_be_missing() {
        let said = |record_seq, from_genesis| {
            let n = NotOpenedEntries {
                class: NotOpened::NoKeyRecord,
                entries: 1,
                first_seq: 3,
                first_key: "dek-1".into(),
                record_seq,
            };
            why(&n, from_genesis)
        };
        for seq in [None, Some(7)] {
            for from_genesis in [false, true] {
                let said = said(seq, from_genesis);
                let where_it_is = said.contains("is at seq 7");
                assert_eq!(where_it_is, seq.is_some(), "{said}");
                let give = said.contains("Give the archive");
                assert_eq!(give, !from_genesis, "{said}");
                let not_the_servers = said.contains("one the server did not write");
                assert_eq!(not_the_servers, from_genesis, "{said}");
            }
        }
    }

    /// The mark is on the process before the KEK is read: here the key file is not even there.
    #[cfg(target_os = "linux")]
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
        // A key the files name, so that the bundle is taken for theirs.
        let row = attenuo_audit::KeyRow {
            id: "default-d1".into(),
            purpose: attenuo_audit::KeyRowPurpose::Dek,
            kek_backend: "file".into(),
            kek_ref: "/etc/attenuo/kek".into(),
            kek_version: 1,
            wrapped: vec![1; 60],
            commitment: "0".repeat(64),
            state: attenuo_audit::KeyRowState::Active,
            claimed_by: None,
            claimed_epoch: None,
            created_at: at,
            retired_at: None,
        };
        let opening = Opening {
            bundle: KeyBundle::new(default.clone(), at, vec![row]).unwrap(),
            section: toml::from_str(&section).unwrap(),
        };
        let jwks = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/sealed-logs/jwks.json");
        let trust = crate::jwks_file(&jwks).unwrap();
        let mut report = attenuo_audit::verify_export(&export, &trust).unwrap();
        let verified = VerifiedExport::new(&export, &report).unwrap();
        // A file that does not verify never comes this far.
        report.report.ok = false;
        assert!(VerifiedExport::new(&export, &report).is_none());
        let e = opening.run(&default, &[verified]).unwrap_err();
        assert!(format!("{e:#}").contains("key_path"), "{e:#}");
        assert_eq!(attenuo_kms::process::is_dumpable(), Some(false));
    }
}
