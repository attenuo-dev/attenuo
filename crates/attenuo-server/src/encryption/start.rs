//! Which stores and configs a server does not start with (ADR-0040): the start rules, as
//! functions of the config and of what the store says about itself ([`StoreAnswers`]).
//!
//! | The rule | Its function |
//! |---|---|
//! | no `[encryption]`, and the store holds sealed content | [`without_encryption`] |
//! | no `[encryption]`, and turning it on began for the store | [`was_not_begun`] |
//! | `[encryption]`, and it was not turned on for the store, or not all the way | [`was_enabled`] |
//! | `[encryption]` with tenancy on | [`tenancy_is_off`] |
//! | `[encryption]` with `[admin_ui.scim]` | [`console_scim_is_off`] |
//! | the key file beside the database it protects | [`key_is_apart`] |
//! | `[encryption]`, and the store holds console accounts or groups | [`no_console_accounts`] |
//! | the process cannot be marked as one that is not dumped | [`not_dumpable`] |
//!
//! [`check_store`] asks those about the store, at the start and, on Postgres, again before each
//! term the node serves: another node may have used the store since. [`check_config`] asks the
//! others, before the store is opened. The two rules of a server without `[encryption]` are in
//! force; the others are for a server that has it, which no start accepts yet.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use attenuo_audit::{AuditError, EncryptionRow, EncryptionState};
use attenuo_kms::process::{mark_not_dumpable, Dumpable};

use crate::config::EncryptionSection;
use crate::Config;

/// What the start rules ask of a store. The SQLite store answers in `state.rs`, the one file
/// that names its types.
pub trait StoreAnswers: Send + Sync {
    /// A row that says its content is, or was, sealed.
    ///
    /// # Errors
    ///
    /// The store cannot be read.
    fn sealed_row(&self) -> Result<Option<EncryptionRow>, AuditError>;
    /// How far turning encryption on came.
    ///
    /// # Errors
    ///
    /// The store cannot be read, or no order of the command's writes leaves what it holds.
    fn state(&self) -> Result<EncryptionState, AuditError>;
    /// The first of `attenuo_audit::CONSOLE_ACCOUNT_TABLES` that has a row.
    ///
    /// # Errors
    ///
    /// The store cannot be read.
    fn console_accounts(&self) -> Result<Option<&'static str>, AuditError>;
}

macro_rules! answers {
    ($store:ty) => {
        impl $crate::encryption::start::StoreAnswers for $store {
            fn sealed_row(
                &self,
            ) -> Result<Option<attenuo_audit::EncryptionRow>, attenuo_audit::AuditError> {
                self.encryption_row()
            }
            fn state(&self) -> Result<attenuo_audit::EncryptionState, attenuo_audit::AuditError> {
                self.encryption_state()
            }
            fn console_accounts(&self) -> Result<Option<&'static str>, attenuo_audit::AuditError> {
                self.console_account_rows()
            }
        }
    };
}
pub(crate) use answers;
#[cfg(feature = "postgres")]
answers!(attenuo_audit::PostgresAudit);

/// The rules about the store, for a server that has `[encryption]` (`encrypted`) or not. The
/// store at `place` (a SQLite file's path, a Postgres schema's name) must have the keys its
/// checkpoints are verified with.
///
/// How far turning encryption on came is asked of a server without the section only when this
/// build reads sealed records: a store where it began does not open in any other.
///
/// # Errors
///
/// The first rule broken, or the store cannot answer.
pub fn check_store(encrypted: bool, place: &str, store: &dyn StoreAnswers) -> anyhow::Result<()> {
    const STATE: &str = "reading whether encryption was turned on for the store";
    if encrypted {
        let accounts = store
            .console_accounts()
            .context("looking for accounts of the admin console in the store")?;
        no_console_accounts(accounts)?;
        return was_enabled(store.state().context(STATE)?);
    }
    let row = store
        .sealed_row()
        .context("looking for sealed content in the store")?;
    without_encryption(row.as_ref())?;
    if attenuo_audit::reads_sealed_records(place) {
        was_not_begun(store.state().context(STATE)?)?;
    }
    Ok(())
}

/// A server without `[encryption]` does not start over a store that holds, or held, sealed
/// content: it could read none of it, and would write clear rows among the sealed ones. `row`
/// is the store's answer, judged from its key rows (`attenuo_audit::EncryptionRow` says why
/// they tell), never from the oldest build that may read it.
///
/// # Errors
///
/// `row` is `Some`.
pub fn without_encryption(row: Option<&EncryptionRow>) -> anyhow::Result<()> {
    let Some(EncryptionRow { table, tenant }) = row else {
        return Ok(());
    };
    anyhow::bail!(
        "this store holds content of tenant `{tenant}` that is sealed under a key you hold (a \
         row in `{table}`), and the config has no [encryption] section. Without the key this \
         server can read none of it. Put the [encryption] section back as it was; a release \
         that does not accept the section cannot run this store"
    )
}

/// A server without `[encryption]` does not start over a store where turning encryption on
/// began: the command's record is in the audit log, and the command has to end first.
///
/// # Errors
///
/// `state` is anything but `NotEnabled`.
pub fn was_not_begun(state: EncryptionState) -> anyhow::Result<()> {
    match state {
        EncryptionState::NotEnabled => Ok(()),
        EncryptionState::Unfinished | EncryptionState::Enabled => anyhow::bail!(
            "turning encryption on for this store began, and the config has no [encryption] \
             section. Put the section back, stop the server and run `attenuo store \
             enable-encryption` again: it finishes what is missing"
        ),
    }
}

/// The rules about the config of a server with `[encryption]`, in the order an operator would
/// repair them. The section's own check ([`EncryptionSection::check`]) is one of them.
/// `database` is the SQLite database's file; `None` for one in memory and for Postgres.
///
/// # Errors
///
/// The first rule broken.
pub fn check_config(
    config: &Config,
    section: &EncryptionSection,
    database: Option<&Path>,
) -> anyhow::Result<()> {
    section.check()?;
    tenancy_is_off(config)?;
    console_scim_is_off(config)?;
    if let (Some(key), Some(database)) = (&section.key_path, database) {
        key_is_apart(key, database)?;
    }
    Ok(())
}

/// A server does not turn encryption on by itself: the command does, with the server stopped.
///
/// # Errors
///
/// `state` is anything but `Enabled`.
pub fn was_enabled(state: EncryptionState) -> anyhow::Result<()> {
    match state {
        EncryptionState::Enabled => Ok(()),
        EncryptionState::NotEnabled => anyhow::bail!(
            "the config has an [encryption] section, and encryption was never turned on for this \
             store. Stop the server and run `attenuo store enable-encryption`, or remove the \
             section"
        ),
        EncryptionState::Unfinished => anyhow::bail!(
            "turning encryption on for this store began and did not end. Stop the server and run \
             `attenuo store enable-encryption` again: it finishes what is missing"
        ),
    }
}

/// With tenancy on, every tenant is encrypted or none is, and only the default tenant can have
/// keys yet.
///
/// # Errors
///
/// `[tenancy] enabled = true`.
pub fn tenancy_is_off(config: &Config) -> anyhow::Result<()> {
    if config.tenancy.as_ref().is_some_and(|t| t.enabled) {
        anyhow::bail!(
            "[encryption] cannot be used with [tenancy] enabled = true yet: with tenancy on, \
             every tenant is encrypted or none is, and tenants cannot have keys of their own \
             yet. Remove one of the two"
        );
    }
    Ok(())
}

/// The accounts and groups that the identity provider sends (ADR-0045) are stored as they come,
/// so a server with keys does not take them.
///
/// # Errors
///
/// The config has `[admin_ui.scim]`.
pub fn console_scim_is_off(config: &Config) -> anyhow::Result<()> {
    if config.admin_ui.scim.is_some() {
        anyhow::bail!(
            "[encryption] cannot be used with [admin_ui.scim] yet: the console's accounts and \
             groups are not stored sealed yet. Remove one of the two"
        );
    }
    Ok(())
}

/// The key file is not in the database's directory or below it. Whoever copies that directory
/// (a backup, a snapshot of the volume, a mistake) would have the key with what it protects.
///
/// Links are followed, on both sides: the directories the two paths name are compared, and
/// those of the files the paths lead to. A key file that is not there yet is judged by where
/// it would be. Hard links and one directory mounted at two places are not seen.
///
/// # Errors
///
/// The rule is broken, or a path cannot be resolved.
pub fn key_is_apart(key: &Path, database: &Path) -> anyhow::Result<()> {
    for dir in places(database).context("[audit] sqlite_path")? {
        for place in places(key).context("[encryption] key_path")? {
            if place.starts_with(&dir) {
                anyhow::bail!(
                    "[encryption] key_path {} is in the directory of the database, {}, or below \
                     it: a copy of that directory would hold the key together with what it \
                     protects. Keep the key file in a directory of its own, outside the \
                     database's",
                    key.display(),
                    dir.display()
                );
            }
        }
    }
    Ok(())
}

/// The directories a file is in: the one its path names, and that of the file it leads to.
fn places(file: &Path) -> io::Result<[PathBuf; 2]> {
    let parent = |p: &Path| p.parent().map_or_else(PathBuf::new, Path::to_path_buf);
    let named = resolve(&parent(file), 0)?;
    Ok([named, parent(&resolve(file, 0)?)])
}

/// `path` with every link followed. What does not exist, or cannot be read, keeps its name
/// below the part that does.
fn resolve(path: &Path, links: u32) -> io::Result<PathBuf> {
    /// As many as Linux follows.
    const MOST_LINKS: u32 = 40;
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    let missing = match path.canonicalize() {
        Ok(found) => return Ok(found),
        Err(e) => e,
    };
    let parent = path.parent().map_or(Path::new("."), |p| p);
    // A link to nothing yet: what matters is where it points.
    if let Ok(target) = std::fs::read_link(path) {
        if links == MOST_LINKS {
            return Err(missing);
        }
        return resolve(&parent.join(target), links + 1);
    }
    // `..` below a directory that is not there says nothing.
    let name: OsString = path.file_name().ok_or(missing)?.into();
    Ok(resolve(parent, links)?.join(name))
}

/// How the console's accounts and groups (ADR-0045) are kept on an encrypted store is not
/// decided, so such a store must hold none. `table` is the first table that has a row.
///
/// # Errors
///
/// `table` is `Some`.
pub fn no_console_accounts(table: Option<&str>) -> anyhow::Result<()> {
    if let Some(table) = table {
        anyhow::bail!(
            "[encryption] cannot be used with this store yet: it holds accounts or groups of \
             the admin console (a row in `{table}`), which cannot be sealed yet. Remove the \
             [encryption] section"
        );
    }
    Ok(())
}

/// Mark this process as one the system does not dump, once at the start of a server with
/// `[encryption]`: a core dump would hold the keys. A system without such a mark is logged as a
/// warning.
///
/// # Errors
///
/// The system has the mark and refused it.
pub fn not_dumpable() -> anyhow::Result<()> {
    judge_dumpable(mark_not_dumpable()).map(|_| ())
}

/// Whether the process is marked.
pub(super) fn judge_dumpable(marked: io::Result<Dumpable>) -> anyhow::Result<bool> {
    match marked {
        Ok(Dumpable::Marked) => Ok(true),
        Ok(Dumpable::Unsupported) => {
            tracing::warn!(
                "[encryption] this system cannot keep a process out of core dumps: a dump of \
                 this server would hold its keys. Turn core dumps off for it"
            );
            Ok(false)
        }
        Err(e) => Err(e).context(
            "[encryption] the process could not be marked as not dumpable, and a core dump \
             would hold the keys",
        ),
    }
}
