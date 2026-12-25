//! The key encryption key (KEK) of `[encryption]`, as a server and the offline commands reach
//! it (ADR-0040 section 5): [`build_wrapper`] and [`OpeningWrapper`].
//!
//! **Not reachable yet** in a server: `[encryption]` is refused at start.
//!
//! An offline command needs the key now, so it takes [`build_wrapper`], which opens the backend
//! at once and fails when it cannot. A server must start without the key and find it later
//! (ADR-0040 section 4), so it takes an [`OpeningWrapper`]. What it starts without:
//!
//! | The backend | At the server's start |
//! |---|---|
//! | a key file, or Vault's token file, that is not there yet or cannot be read now | the server starts, and every use asks again |
//! | a key file, or token file, that breaks a file rule or holds no key or token | refused: it stays so until an operator changes it |
//! | a section that does not hold together ([`EncryptionSection::check`]), or a CA file that cannot be used | refused |
//!
//! Vault itself is not asked by either. An [`OpeningWrapper`] asks it at the first use that
//! reaches it, before anything is wrapped or unwrapped, whether the key is one to use, so a key
//! that would refuse a start is refused as well when Vault is down then and answers later. A
//! start asks at once, with [`OpeningWrapper::check`].
//!
//! A key file is opened again after it was refused or refused a key, so a wrong file is not
//! kept: once the right one is there, it is used with no restart. Whether a file is the right
//! one, the server's key ring says (`encryption/ring.rs`).

use std::fmt;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use attenuo_kms::vault::{
    VaultCheckError, VaultConfigError, VaultConnection, VaultSettings, VaultWrapper,
};
use attenuo_kms::{
    FileWrapper, KeyWrapper, WrapContext, WrapError, WrapErrorKind, Wrapped, KEY_LEN,
};
use zeroize::Zeroizing;

use crate::section::{EncryptionBackend, EncryptionSection, EncryptionVaultSection, VAULT_SECTION};

/// The longest a connection to Vault takes to open. A call ends at its own deadline.
const VAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The KEK of `section`, opened now: the key file is read, or Vault's token file, which asks
/// Vault nothing yet.
///
/// # Errors
///
/// [`EncryptionSection::check`]'s, and a backend that cannot be opened: the key file or the
/// token file is missing, breaks a file rule or holds no key or token, or the CA file cannot be
/// used. The message names the setting and the file, never a key or a token.
pub fn build_wrapper(section: &EncryptionSection) -> anyhow::Result<Arc<dyn KeyWrapper>> {
    section.check()?;
    match open(section) {
        Ok(Kek::File(w)) => Ok(Arc::from(w as Box<dyn KeyWrapper>)),
        Ok(Kek::Vault(w)) => Ok(Arc::new(w)),
        Err(e) => Err(e.refusal()),
    }
}

/// A backend, opened.
enum Kek {
    File(Box<FileWrapper>),
    Vault(VaultWrapper),
}

impl Kek {
    fn wrapper(&self) -> &dyn KeyWrapper {
        match self {
            Self::File(w) => &**w,
            Self::Vault(w) => w,
        }
    }
}

/// Why a backend was not opened.
struct NotOpened {
    /// The setting that is refused, when the error does not name it.
    setting: &'static str,
    error: WrapError,
    /// Whether the same section may open later, with no change by an operator to what is
    /// refused: a file that is not there yet.
    may_open_later: bool,
}

impl NotOpened {
    /// Refused until an operator changes something.
    fn for_good(kind: WrapErrorKind, detail: String) -> Self {
        Self {
            setting: "[encryption]",
            error: WrapError::new(kind, detail),
            may_open_later: false,
        }
    }

    fn refusal(&self) -> anyhow::Error {
        anyhow::anyhow!("{}: the key cannot be opened: {}", self.setting, self.error)
    }
}

/// Open the backend of `section`, which passed its check.
fn open(section: &EncryptionSection) -> Result<Kek, NotOpened> {
    // The check has made sure that each backend has its own settings.
    let unset = || {
        NotOpened::for_good(
            WrapErrorKind::Unavailable,
            "[encryption] does not hold the settings of its backend".into(),
        )
    };
    match section.backend {
        EncryptionBackend::File => open_file(section.key_path.as_deref().ok_or_else(unset)?),
        EncryptionBackend::Vault => open_vault(section.vault.as_ref().ok_or_else(unset)?),
    }
}

fn open_file(path: &Path) -> Result<Kek, NotOpened> {
    FileWrapper::open(path)
        .map(|w| Kek::File(Box::new(w)))
        .map_err(|error| NotOpened {
            setting: "[encryption] key_path",
            // A file that breaks a rule or holds no key is `KeyDenied`.
            may_open_later: error.kind() != WrapErrorKind::KeyDenied,
            error,
        })
}

fn open_vault(v: &EncryptionVaultSection) -> Result<Kek, NotOpened> {
    let roots = match &v.ca_pem_path {
        Some(path) => Some(
            attenuo_kms::ca_file::read(path)
                .and_then(|pem| attenuo_kms::ca_file::certificates(&pem))
                .map_err(|e| {
                    let detail = format!("{VAULT_SECTION} ca_pem_path {}: {e}", path.display());
                    NotOpened::for_good(WrapErrorKind::Unavailable, detail)
                })?,
        ),
        None => None,
    };
    let settings = VaultSettings {
        section: VAULT_SECTION,
        address: &v.address,
        mount: &v.mount,
        namespace: None,
        token_path: &v.token_path,
        roots,
        timeout: VAULT_CONNECT_TIMEOUT,
    };
    // Without its token attenuo has no credential at Vault: the class of a refused one, which
    // withdraws nobody's keys.
    let refused = |e: VaultConfigError| NotOpened {
        setting: "[encryption]",
        may_open_later: e.is_token_unread(),
        error: WrapError::new(WrapErrorKind::CredentialRefused, e.to_string()),
    };
    let connection = VaultConnection::open(settings).map_err(refused)?;
    VaultWrapper::new(&connection, VAULT_SECTION, &v.key)
        .map(Kek::Vault)
        .map_err(refused)
}

/// The KEK of a running server: it has the backend and the key reference of its section from
/// the start, and opens the backend at its first use, when the start could not
/// ([`OpeningWrapper::start`]).
///
/// While it cannot be opened, each use tries again and fails with the opening's error. How
/// often that is, the key cache decides: it leaves a service or a credential it could not use
/// alone for [`attenuo_kms::RETRY_PAUSE`]. One use opens at a time; the others that arrive
/// meanwhile wait for it, up to their own deadline, and share what it finds. Vault counts as
/// open once it said that the key is one to use ([`VaultWrapper::check`]); it then stays open.
/// A key file stays open until a use of it fails with an error of the key class.
///
/// The use that opens reads a file with no way to interrupt it, as a backend does: on a
/// filesystem that hangs, that one use can outlast its deadline.
pub struct OpeningWrapper {
    section: EncryptionSection,
    key_ref: String,
    kek: Mutex<Option<Arc<Kek>>>,
    opening: Mutex<Opening>,
    ended: Condvar,
    /// Tests: run by each use that opens, before it does.
    #[cfg(test)]
    before_open: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// The attempts to open: how many ended, whether one runs, and how the last one failed.
#[derive(Default)]
struct Opening {
    ended: u64,
    running: bool,
    failed: Option<WrapError>,
    /// Vault as it was opened, whose key was not found to be one to use yet.
    unchecked: Option<VaultWrapper>,
    /// Why Vault's key is not one to use, as it was last logged.
    unsuitable: Option<String>,
    /// Tests: how many uses wait for the attempt that runs.
    #[cfg(test)]
    waiting: usize,
}

impl fmt::Debug for OpeningWrapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpeningWrapper")
            .field("backend", &self.backend())
            .field("key_ref", &self.key_ref)
            .field("open", &self.is_open())
            .finish_non_exhaustive()
    }
}

/// Ends an attempt whatever becomes of it, so that a panic leaves nobody waiting.
struct Attempt<'a> {
    of: &'a OpeningWrapper,
    failed: Option<WrapError>,
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        let mut st = self.of.lock();
        st.running = false;
        st.ended += 1;
        st.failed = self.failed.take();
        drop(st);
        self.of.ended.notify_all();
    }
}

impl OpeningWrapper {
    /// The KEK of `section` for a server that starts: opened now when it can be. A file that is
    /// not there yet is logged as a warning, and the server starts without its key.
    ///
    /// # Errors
    ///
    /// What stays wrong until an operator changes it (the table of this module).
    pub fn start(section: &EncryptionSection) -> anyhow::Result<Self> {
        section.check()?;
        let key_ref = match (&section.key_path, &section.vault) {
            (Some(path), _) => path.display().to_string(),
            (None, Some(v)) => format!("{}/{}", v.mount, v.key),
            (None, None) => String::new(),
        };
        let wrapper = Self {
            section: section.clone(),
            key_ref,
            kek: Mutex::default(),
            opening: Mutex::default(),
            ended: Condvar::new(),
            #[cfg(test)]
            before_open: Mutex::default(),
        };
        match open(section) {
            Ok(Kek::Vault(vault)) => wrapper.lock().unchecked = Some(vault),
            Ok(file) => *wrapper.kek() = Some(Arc::new(file)),
            Err(e) if e.may_open_later => tracing::warn!(
                backend = wrapper.backend(),
                key_ref = wrapper.key_ref(),
                error = %e.error,
                "the key of [encryption] cannot be opened yet: the server starts without it and \
                 tries again"
            ),
            Err(e) => return Err(e.refusal()),
        }
        Ok(wrapper)
    }

    /// Whether the backend is open: a key file that was read, a key in Vault that was found to
    /// be one to use. It does not say that the key is the store's.
    pub fn is_open(&self) -> bool {
        self.kek().is_some()
    }

    fn kek(&self) -> MutexGuard<'_, Option<Arc<Kek>>> {
        self.kek.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The check of the key a server makes at start: with Vault, [`VaultWrapper::check`]. A key
    /// file was checked when it was opened.
    ///
    /// # Errors
    ///
    /// [`VaultCheckError::Unsuitable`] for a key that is not one to use, whatever is retried;
    /// [`VaultCheckError::Failed`] when the backend cannot be opened yet, or could not answer.
    pub fn check(&self, deadline: Instant) -> Result<(), VaultCheckError> {
        let before = self.is_open();
        match &*self.opened(deadline)? {
            // Asked again: what opened it now asked already.
            Kek::Vault(w) if before => w.check(deadline).map(drop),
            _ => Ok(()),
        }
    }

    /// Run `f` on the open backend. A key file that failed with an error of the key class is let
    /// go of: the next use reads whatever file is there then.
    fn with<T>(
        &self,
        deadline: Instant,
        f: impl FnOnce(&dyn KeyWrapper) -> Result<T, WrapError>,
    ) -> Result<T, WrapError> {
        let kek = self.opened(deadline).map_err(|e| match e {
            VaultCheckError::Failed(e) => e,
            // Vault answers, and the key is refused.
            e => WrapError::new(WrapErrorKind::KeyDenied, e.to_string()),
        })?;
        f(kek.wrapper()).inspect_err(|e| {
            if matches!(*kek, Kek::File(_)) && e.class().withdraws_keys() {
                self.kek().take_if(|k| Arc::ptr_eq(k, &kek));
            }
        })
    }

    fn lock(&self) -> MutexGuard<'_, Opening> {
        self.opening.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The backend, opened now if it was not: by this call, or by the one that is at it.
    fn opened(&self, deadline: Instant) -> Result<Arc<Kek>, VaultCheckError> {
        if let Some(kek) = self.kek().clone() {
            return Ok(kek);
        }
        let mut st = self.lock();
        if st.running {
            let before = st.ended;
            #[cfg(test)]
            {
                st.waiting += 1;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            st = self
                .ended
                .wait_timeout_while(st, left, |st| st.ended == before)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            if let Some(kek) = self.kek().clone() {
                return Ok(kek);
            }
            if st.ended == before {
                return Err(WrapError::new(
                    WrapErrorKind::Timeout,
                    format!(
                        "the deadline passed while the key {} was opened",
                        self.key_ref
                    ),
                )
                .into());
            }
            if let Some(e) = &st.failed {
                return Err(e.clone().into());
            }
            // The attempt ended with nothing to say (a panic).
            return Err(WrapError::new(
                WrapErrorKind::Unavailable,
                format!("the key {} was not opened", self.key_ref),
            )
            .into());
        }
        if let Some(kek) = self.kek().clone() {
            return Ok(kek);
        }
        st.running = true;
        let unchecked = st.unchecked.clone();
        drop(st);
        let mut attempt = Attempt {
            of: self,
            failed: None,
        };
        #[cfg(test)]
        {
            let hook = self.before_open.lock().unwrap().clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        match self.open_now(unchecked, deadline) {
            Ok(kek) => {
                tracing::info!(
                    backend = self.backend(),
                    key_ref = self.key_ref(),
                    "the key of [encryption] was opened"
                );
                let kek = Arc::new(kek);
                *self.kek() = Some(kek.clone());
                Ok(kek)
            }
            Err(e) => {
                attempt.failed = Some(match &e {
                    VaultCheckError::Failed(e) => e.clone(),
                    e => WrapError::new(WrapErrorKind::KeyDenied, e.to_string()),
                });
                Err(e)
            }
        }
    }

    /// Open the backend, or take `vault`, which was opened, and have Vault say that its key is
    /// one to use.
    fn open_now(
        &self,
        vault: Option<VaultWrapper>,
        deadline: Instant,
    ) -> Result<Kek, VaultCheckError> {
        let kek = match vault {
            Some(vault) => Kek::Vault(vault),
            None => open(&self.section).map_err(|e| e.error)?,
        };
        if let Kek::Vault(vault) = &kek {
            self.lock().unchecked = Some(vault.clone());
            let checked = vault.check(deadline);
            let why = match &checked {
                Err(e @ VaultCheckError::Unsuitable { .. }) => Some(e.to_string()),
                _ => None,
            };
            let mut st = self.lock();
            if why.is_some() && why != st.unsuitable {
                tracing::error!(
                    key_ref = self.key_ref(),
                    error = why.as_deref(),
                    "the key of [encryption] is not one to use: nothing is sealed under it"
                );
            }
            st.unsuitable = why;
            drop(st);
            checked?;
        }
        Ok(kek)
    }
}

impl KeyWrapper for OpeningWrapper {
    fn backend(&self) -> &'static str {
        match self.section.backend {
            EncryptionBackend::File => "file",
            EncryptionBackend::Vault => "vault",
        }
    }

    fn key_ref(&self) -> &str {
        &self.key_ref
    }

    fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.with(deadline, |k| k.wrap(key, ctx, deadline))
    }

    fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        self.with(deadline, |k| k.unwrap(wrapped, ctx, deadline))
    }

    fn rewrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.with(deadline, |k| k.rewrap(wrapped, ctx, deadline))
    }
}

#[cfg(test)]
mod tests;
